package parser

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

type PythonParser struct{}

func NewPythonParser() *PythonParser      { return &PythonParser{} }
func (p *PythonParser) Ecosystem() string { return "pypi" }
func (p *PythonParser) Match(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	return name == "poetry.lock" || name == "uv.lock" || name == "pipfile.lock" || name == "pyproject.toml" || strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")
}
func (p *PythonParser) Parse(ctx context.Context, root, path string) ([]Component, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(filepath.Base(path)) {
	case "poetry.lock", "uv.lock":
		return parsePythonLock(data, filepath.Join(filepath.Dir(path), "pyproject.toml"))
	case "pipfile.lock":
		return parsePipfileLock(data)
	case "pyproject.toml":
		return parsePyproject(data)
	default:
		return parseRequirements(path, map[string]bool{})
	}
}

func normalizePythonName(name string) string {
	return regexp.MustCompile(`[-_.]+`).ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

func pythonComponent(name, version string, direct bool) Component {
	name = normalizePythonName(name)
	specification := strings.TrimSpace(version)
	version = specification
	if strings.HasPrefix(specification, "==") && !strings.Contains(specification, "*") {
		version = strings.TrimSpace(strings.TrimLeft(specification, "="))
	}
	return Component{Ecosystem: "pypi", Name: name, Version: version, PURL: resolvedPURL("pypi", name, version), License: "UNKNOWN", IsDirect: direct, DependencyDepth: map[bool]int16{true: 1, false: 2}[direct]}
}

type pythonLock struct {
	Package []struct {
		Name         string                 `toml:"name"`
		Version      string                 `toml:"version"`
		Dependencies map[string]interface{} `toml:"dependencies"`
	} `toml:"package"`
}

func parsePythonLock(data []byte, manifestPath string) ([]Component, error) {
	var lock pythonLock
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	direct := pyprojectDirectDependencies(manifestPath)
	purls := map[string]string{}
	components := make([]Component, 0, len(lock.Package))
	for _, pkg := range lock.Package {
		component := pythonComponent(pkg.Name, pkg.Version, direct[normalizePythonName(pkg.Name)])
		components = append(components, component)
		purls[component.Name] = component.PURL
	}
	for i := range lock.Package {
		if components[i].IsDirect {
			continue
		}
		for _, parent := range lock.Package {
			for dependency := range parent.Dependencies {
				if normalizePythonName(dependency) == components[i].Name {
					components[i].ParentPURL = purls[normalizePythonName(parent.Name)]
					break
				}
			}
		}
	}
	return components, nil
}

func parsePyproject(data []byte) ([]Component, error) {
	var project struct {
		Project struct {
			Dependencies []string    `toml:"dependencies"`
			License      interface{} `toml:"license"`
		} `toml:"project"`
		Tool struct {
			Poetry struct {
				Dependencies map[string]interface{} `toml:"dependencies"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if err := toml.Unmarshal(data, &project); err != nil {
		return nil, err
	}
	components := make([]Component, 0)
	for name, specification := range project.Tool.Poetry.Dependencies {
		if normalizePythonName(name) == "python" {
			continue
		}
		version := poetryVersion(specification)
		components = append(components, pythonComponent(name, version, true))
	}
	for _, dependency := range project.Project.Dependencies {
		name, version := splitPythonRequirement(dependency)
		if name != "" && version != "" {
			components = append(components, pythonComponent(name, version, true))
		}
	}
	return components, nil
}

func poetryVersion(specification interface{}) string {
	switch value := specification.(type) {
	case string:
		return strings.TrimSpace(value)
	case map[string]interface{}:
		if version, ok := value["version"].(string); ok {
			return strings.TrimSpace(version)
		}
	}
	return ""
}

func pyprojectDirectDependencies(path string) map[string]bool {
	components, err := parsePyproject(mustRead(path))
	direct := map[string]bool{}
	if err != nil {
		return direct
	}
	for _, component := range components {
		direct[component.Name] = true
	}
	return direct
}
func mustRead(path string) []byte {
	data, _ := os.ReadFile(path)
	return data
}

func splitPythonRequirement(line string) (string, string) {
	line = strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
	if index := strings.IndexAny(line, "=<>!~"); index >= 0 {
		name := strings.TrimSpace(line[:index])
		if extra := strings.Index(name, "["); extra >= 0 {
			name = name[:extra]
		}
		return name, strings.TrimSpace(line[index:])
	}
	return strings.TrimSpace(line), ""
}

func parsePipfileLock(data []byte) ([]Component, error) {
	var lock struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	components := make([]Component, 0, len(lock.Default))
	for name, dependency := range lock.Default {
		if version := strings.TrimPrefix(dependency.Version, "=="); version != "" {
			components = append(components, pythonComponent(name, version, true))
		}
	}
	return components, nil
}

func parseRequirements(path string, visited map[string]bool) ([]Component, error) {
	absolute, _ := filepath.Abs(path)
	if visited[absolute] {
		return nil, nil
	}
	visited[absolute] = true
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	components := make([]Component, 0)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		line = strings.TrimSpace(strings.SplitN(line, " --hash=", 2)[0])
		if line == "" || strings.HasPrefix(line, "--") && !strings.HasPrefix(line, "--requirement") {
			continue
		}
		var include string
		if strings.HasPrefix(line, "-r") {
			include = strings.TrimSpace(strings.TrimPrefix(line, "-r"))
		} else if strings.HasPrefix(line, "--requirement") {
			include = strings.TrimSpace(strings.TrimPrefix(line, "--requirement"))
		}
		if include != "" {
			include = strings.Trim(include, " \"'")
			if filepath.IsAbs(include) {
				continue
			}
			nested, err := parseRequirements(filepath.Join(filepath.Dir(path), include), visited)
			if err != nil {
				return nil, err
			}
			components = append(components, nested...)
			continue
		}
		if strings.HasPrefix(line, "-c") || strings.HasPrefix(line, "-e") || strings.HasPrefix(line, ".") || strings.Contains(line, "://") {
			continue
		}
		name, version := splitPythonRequirement(line)
		if name != "" && version != "" {
			components = append(components, pythonComponent(name, version, true))
		}
	}
	return components, scanner.Err()
}
