package maven

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const mavenTreeOutput = "scagent-dep-tree.json"

type mavenTreeNode struct {
	GroupID    string          `json:"groupId"`
	ArtifactID string          `json:"artifactId"`
	Version    string          `json:"version"`
	Scope      string          `json:"scope"`
	Optional   bool            `json:"optional"`
	Children   []mavenTreeNode `json:"children"`
}

type mavenTreeOutputFile struct {
	manifestPath string
	root         mavenTreeNode
}

type mavenTreeRunner interface {
	Run(context.Context, string, ScanOptions) ([]mavenTreeOutputFile, error)
}

type commandTreeRunner struct{}

func (commandTreeRunner) Run(ctx context.Context, root string, options ScanOptions) ([]mavenTreeOutputFile, error) {
	binary := options.MvnBinary
	if binary == "" {
		binary = "mvn"
	}
	if _, err := exec.LookPath(binary); err != nil {
		return nil, fmt.Errorf("mvn 不可用：%w", err)
	}
	_ = removeMavenTreeOutputs(root)
	timeout := time.Duration(options.MvnTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	commandContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	arguments := []string{
		"-B", "-q", "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree",
		"-DoutputType=json", "-DoutputFile=" + mavenTreeOutput, "-DappendOutput=false",
	}
	if options.SettingsXMLPath != "" {
		arguments = append(arguments, "-s", options.SettingsXMLPath)
	}
	localRepository := options.MavenRepoLocal
	temporaryRepository := ""
	if localRepository == "" {
		directory, err := os.MkdirTemp(root, ".scagent-m2-")
		if err != nil {
			return nil, fmt.Errorf("创建隔离 Maven 仓库失败：%w", err)
		}
		temporaryRepository = directory
		localRepository = directory
	}
	if temporaryRepository != "" {
		defer os.RemoveAll(temporaryRepository)
	}
	absoluteRepository, err := filepath.Abs(localRepository)
	if err != nil {
		return nil, err
	}
	arguments = append(arguments, "-Dmaven.repo.local="+absoluteRepository)
	command := exec.CommandContext(commandContext, binary, arguments...)
	command.Dir = root
	configureMavenProcess(command)
	var stdout, stderr tailBuffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	runErr := command.Run()
	_ = removeMavenTreeOutputsOnError(root, runErr)
	if commandContext.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("mvn dependency:tree 超过 %d 秒，已终止进程组；%s", options.MvnTimeoutSec, stderr.String())
	}
	if runErr != nil {
		return nil, fmt.Errorf("mvn dependency:tree 执行失败：%w；%s", runErr, stderr.String())
	}
	outputs, err := readMavenTreeOutputs(root)
	if err != nil {
		return nil, err
	}
	_ = removeMavenTreeOutputs(root)
	return outputs, nil
}

func readMavenTreeOutputs(root string) ([]mavenTreeOutputFile, error) {
	outputs := make([]mavenTreeOutputFile, 0)
	var warnings []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && mavenSkippedDirectories[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Name() != mavenTreeOutput || !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Size() > 64<<20 {
			warnings = append(warnings, path+" 无效或超过 64 MiB")
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			warnings = append(warnings, err.Error())
			return nil
		}
		var nodes []mavenTreeNode
		var single mavenTreeNode
		if err := json.Unmarshal(data, &single); err == nil && single.ArtifactID != "" {
			nodes = []mavenTreeNode{single}
		} else if err := json.Unmarshal(data, &nodes); err != nil {
			warnings = append(warnings, path+" 不是有效依赖树 JSON")
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		manifest := filepath.Join(filepath.Dir(relative), "pom.xml")
		for _, node := range nodes {
			if node.ArtifactID != "" {
				outputs = append(outputs, mavenTreeOutputFile{manifestPath: filepath.ToSlash(manifest), root: node})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(outputs) == 0 {
		if len(warnings) > 0 {
			return nil, fmt.Errorf("mvn 未生成有效依赖树：%s", strings.Join(warnings, "; "))
		}
		return nil, fmt.Errorf("mvn 未生成任何有效依赖树 JSON")
	}
	return outputs, nil
}

func flattenMavenTrees(outputs []mavenTreeOutputFile, internal map[string]struct{}, includeTest bool) []ResolvedComponent {
	components := make([]ResolvedComponent, 0)
	for _, output := range outputs {
		var walk func([]mavenTreeNode, string, int)
		walk = func(nodes []mavenTreeNode, parentPURL string, depth int) {
			for _, node := range nodes {
				scope := strings.ToLower(strings.TrimSpace(node.Scope))
				if scope == "" {
					scope = "compile"
				}
				if node.Optional || scope == "test" && !includeTest {
					continue
				}
				group := strings.TrimSpace(node.GroupID)
				artifact := strings.TrimSpace(node.ArtifactID)
				version := strings.TrimSpace(node.Version)
				_, isInternal := internal[group+":"+artifact]
				purl := packageURL(group, artifact, version)
				if !isInternal && group != "" && artifact != "" {
					reason := ""
					if version == "" || strings.Contains(version, "${") {
						reason = "Maven 依赖树包含未确定版本"
					}
					components = append(components, ResolvedComponent{
						GroupID: group, ArtifactID: artifact, Version: version, Scope: scope, PURL: purl,
						ManifestPath: output.manifestPath, ParentPURL: parentPURL, Depth: depth,
						IsDirect: depth == 1 && parentPURL == "", ResolutionSource: SourceMvnTree,
						Confidence: 1, UnresolvedReason: reason,
					})
				}
				nextParent := purl
				if isInternal {
					nextParent = parentPURL
				}
				walk(node.Children, nextParent, depth+1)
			}
		}
		walk(output.root.Children, "", 1)
	}
	return components
}

func removeMavenTreeOutputs(root string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			if path != root && mavenSkippedDirectories[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Name() == mavenTreeOutput {
			return os.Remove(path)
		}
		return nil
	})
}

func removeMavenTreeOutputsOnError(root string, runErr error) error {
	if runErr == nil {
		return nil
	}
	return removeMavenTreeOutputs(root)
}

type tailBuffer struct {
	mutex sync.Mutex
	data  []byte
}

func (b *tailBuffer) Write(data []byte) (int, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.data = append(b.data, data...)
	if len(b.data) > 64<<10 {
		b.data = append([]byte(nil), b.data[len(b.data)-64<<10:]...)
	}
	return len(data), nil
}

func (b *tailBuffer) String() string {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	value := string(bytes.TrimSpace(b.data))
	if len(value) > 500 {
		value = value[len(value)-500:]
	}
	return value
}

func processID(command *exec.Cmd) string {
	if command.Process == nil {
		return ""
	}
	return strconv.Itoa(command.Process.Pid)
}
