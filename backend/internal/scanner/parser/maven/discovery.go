package maven

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var mavenSkippedDirectories = map[string]bool{
	".git": true, ".scagent": true, "target": true, "node_modules": true,
	"build": true, "dist": true, "vendor": true,
}

func discoverPOMs(ctx context.Context, root string) ([]discoveredPOM, map[string]struct{}, []string, error) {
	paths := make([]string, 0)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && mavenSkippedDirectories[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Name() == "pom.xml" && entry.Type().IsRegular() && entry.Type()&fs.ModeSymlink == 0 {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	discovered := make([]discoveredPOM, 0, len(paths))
	internal := map[string]struct{}{}
	warnings := make([]string, 0)
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
			warnings = append(warnings, fmt.Sprintf("跳过不可读或超过 4 MiB 的 POM：%s", path))
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("读取 POM 失败：%v", err))
			continue
		}
		project, err := decodePOM(data)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("POM XML 解析失败（%s）：%v", path, err))
			continue
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return nil, nil, nil, err
		}
		group := strings.TrimSpace(project.GroupID)
		if group == "" {
			group = strings.TrimSpace(project.Parent.GroupID)
		}
		artifact := strings.TrimSpace(project.ArtifactID)
		if group != "" && artifact != "" {
			internal[group+":"+artifact] = struct{}{}
		}
		discovered = append(discovered, discoveredPOM{path: filepath.Clean(path), manifestPath: filepath.ToSlash(relative), project: project})
	}
	return discovered, internal, warnings, nil
}

func decodePOM(data []byte) (mavenProject, error) {
	var project mavenProject
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = false
	decoder.AutoClose = xml.HTMLAutoClose
	if err := decoder.Decode(&project); err != nil {
		return project, err
	}
	if project.XMLName.Local != "project" {
		return project, fmt.Errorf("root element is %s, not project", project.XMLName.Local)
	}
	return project, nil
}

func parentChain(current discoveredPOM, all []discoveredPOM, root string) []discoveredPOM {
	byPath := map[string]discoveredPOM{}
	byGAV := map[string]discoveredPOM{}
	for _, item := range all {
		byPath[item.path] = item
		group := effectiveRawGroup(item.project)
		version := effectiveRawVersion(item.project)
		key := group + ":" + strings.TrimSpace(item.project.ArtifactID) + ":" + version
		if _, exists := byGAV[key]; !exists {
			byGAV[key] = item
		}
	}
	chain := []discoveredPOM{current}
	visited := map[string]bool{current.path: true}
	for len(chain) <= 64 {
		parentRef := chain[len(chain)-1].project.Parent
		if strings.TrimSpace(parentRef.ArtifactID) == "" {
			break
		}
		var parent discoveredPOM
		found := false
		if parentRef.RelativePath == nil || strings.TrimSpace(*parentRef.RelativePath) != "" {
			relative := "../pom.xml"
			if parentRef.RelativePath != nil {
				relative = strings.TrimSpace(*parentRef.RelativePath)
			}
			candidate, ok := secureWorkspacePath(root, filepath.Join(filepath.Dir(chain[len(chain)-1].path), filepath.FromSlash(relative)))
			if ok {
				if filepath.Ext(candidate) != ".xml" {
					candidate = filepath.Join(candidate, "pom.xml")
				}
				candidate = filepath.Clean(candidate)
				if item, exists := byPath[candidate]; exists && parentMatches(item.project, parentRef) {
					parent, found = item, true
				}
			}
		}
		if !found {
			key := strings.TrimSpace(parentRef.GroupID) + ":" + strings.TrimSpace(parentRef.ArtifactID) + ":" + strings.TrimSpace(parentRef.Version)
			parent, found = byGAV[key]
		}
		if !found || visited[parent.path] {
			break
		}
		chain = append(chain, parent)
		visited[parent.path] = true
	}
	for left, right := 0, len(chain)-1; left < right; left, right = left+1, right-1 {
		chain[left], chain[right] = chain[right], chain[left]
	}
	return chain
}

func parentMatches(project mavenProject, parent mavenCoordinates) bool {
	return effectiveRawGroup(project) == strings.TrimSpace(parent.GroupID) &&
		strings.TrimSpace(project.ArtifactID) == strings.TrimSpace(parent.ArtifactID) &&
		(strings.TrimSpace(parent.Version) == "" || effectiveRawVersion(project) == strings.TrimSpace(parent.Version))
}

func effectiveRawGroup(project mavenProject) string {
	if value := strings.TrimSpace(project.GroupID); value != "" {
		return value
	}
	return strings.TrimSpace(project.Parent.GroupID)
}

func effectiveRawVersion(project mavenProject) string {
	if value := strings.TrimSpace(project.Version); value != "" {
		return value
	}
	return strings.TrimSpace(project.Parent.Version)
}

func secureWorkspacePath(root, target string) (string, bool) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return "", false
	}
	relative, err := filepath.Rel(rootAbs, targetAbs)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return "", false
	}
	resolvedRoot, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", false
	}
	resolvedTarget, err := filepath.EvalSymlinks(targetAbs)
	if err != nil {
		return "", false
	}
	relative, err = filepath.Rel(resolvedRoot, resolvedTarget)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return "", false
	}
	return targetAbs, true
}
