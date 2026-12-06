package parser

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type NPMParser struct{}

func NewNPMParser() *NPMParser         { return &NPMParser{} }
func (p *NPMParser) Ecosystem() string { return "npm" }
func (p *NPMParser) Match(path string) bool {
	switch filepath.Base(path) {
	case "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "package.json":
		return true
	default:
		return false
	}
}
func (p *NPMParser) Parse(ctx context.Context, root, path string) ([]Component, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	switch filepath.Base(path) {
	case "package-lock.json":
		return parsePackageLock(data)
	case "pnpm-lock.yaml":
		return parsePnpmLock(data)
	case "yarn.lock":
		return parseYarnLock(data, yarnDirectDependencies(filepath.Join(filepath.Dir(path), "package.json"))), nil
	default:
		return parseNPMPackage(data)
	}
}

type npmManifest struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	License              interface{}       `json:"license"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

func (manifest npmManifest) directDependencies() map[string]string {
	result := map[string]string{}
	for _, dependencies := range []map[string]string{manifest.Dependencies, manifest.DevDependencies, manifest.OptionalDependencies} {
		for name, version := range dependencies {
			result[name] = version
		}
	}
	return result
}

func npmLicense(value interface{}) string {
	switch license := value.(type) {
	case string:
		return license
	case map[string]interface{}:
		if name, ok := license["type"].(string); ok {
			return name
		}
	}
	return "UNKNOWN"
}

func npmComponent(name, version, license string, direct bool, parent string, depth int16) Component {
	return Component{Ecosystem: "npm", Name: name, Version: version, PURL: PURL("npm", name, version), License: license, IsDirect: direct, ParentPURL: parent, DependencyDepth: depth}
}

func parseNPMPackage(data []byte) ([]Component, error) {
	var manifest npmManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, err
	}
	components := make([]Component, 0)
	for name, version := range manifest.directDependencies() {
		if strings.HasPrefix(version, "file:") || strings.HasPrefix(version, "link:") || strings.HasPrefix(version, "workspace:") {
			continue
		}
		version = strings.TrimSpace(version)
		component := npmComponent(name, version, "UNKNOWN", true, "", 1)
		component.PURL = resolvedPURL("npm", name, version)
		components = append(components, component)
	}
	return components, nil
}

type npmLockPackage struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	License              interface{}       `json:"license"`
	HasInstallScript     bool              `json:"hasInstallScript"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

func parsePackageLock(data []byte) ([]Component, error) {
	var lock struct {
		Packages     map[string]npmLockPackage `json:"packages"`
		Dependencies map[string]struct {
			Version      string          `json:"version"`
			Dependencies json.RawMessage `json:"dependencies"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	if len(lock.Packages) > 0 {
		root := lock.Packages[""]
		direct := npmManifest{Dependencies: root.Dependencies, DevDependencies: root.DevDependencies, OptionalDependencies: root.OptionalDependencies}.directDependencies()
		rootPURL := PURL("npm", root.Name, root.Version)
		purls := map[string]string{}
		for path, pkg := range lock.Packages {
			if path == "" || pkg.Version == "" {
				continue
			}
			name := pkg.Name
			if name == "" {
				name = path[strings.LastIndex(path, "node_modules/")+len("node_modules/"):]
			}
			purls[path] = PURL("npm", name, pkg.Version)
		}
		components := make([]Component, 0, len(purls))
		for path, pkg := range lock.Packages {
			if path == "" || pkg.Version == "" {
				continue
			}
			name := pkg.Name
			if name == "" {
				name = path[strings.LastIndex(path, "node_modules/")+len("node_modules/"):]
			}
			_, isDirect := direct[name]
			parent := ""
			if !isDirect {
				if index := strings.LastIndex(path, "/node_modules/"); index >= 0 {
					parent = purls[path[:index]]
				} else {
					parent = rootPURL
				}
			}
			component := npmComponent(name, pkg.Version, npmLicense(pkg.License), isDirect, parent, int16(strings.Count(path, "node_modules/")))
			component.HasInstallScript = pkg.HasInstallScript
			components = append(components, component)
		}
		return components, nil
	}
	return parseLegacyNPMDependencies(lock.Dependencies, "", 1)
}

func parseLegacyNPMDependencies(dependencies map[string]struct {
	Version      string          `json:"version"`
	Dependencies json.RawMessage `json:"dependencies"`
}, parent string, depth int16) ([]Component, error) {
	components := make([]Component, 0)
	for name, pkg := range dependencies {
		component := npmComponent(name, pkg.Version, "UNKNOWN", parent == "", parent, depth)
		components = append(components, component)
		if len(pkg.Dependencies) > 0 {
			var children map[string]struct {
				Version      string          `json:"version"`
				Dependencies json.RawMessage `json:"dependencies"`
			}
			if err := json.Unmarshal(pkg.Dependencies, &children); err != nil {
				return nil, err
			}
			nested, err := parseLegacyNPMDependencies(children, component.PURL, depth+1)
			if err != nil {
				return nil, err
			}
			components = append(components, nested...)
		}
	}
	return components, nil
}

type yarnEntry struct {
	name         string
	version      string
	dependencies map[string]string
}

func yarnDirectDependencies(path string) map[string]bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return map[string]bool{}
	}
	var manifest npmManifest
	if json.Unmarshal(data, &manifest) != nil {
		return map[string]bool{}
	}
	direct := map[string]bool{}
	for name := range manifest.directDependencies() {
		direct[name] = true
	}
	return direct
}

func parseYarnLock(data []byte, direct map[string]bool) []Component {
	entries := make([]yarnEntry, 0)
	var current *yarnEntry
	section := ""
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if len(line) == len(strings.TrimLeft(line, " \t")) && strings.HasSuffix(trimmed, ":") {
			if current != nil {
				entries = append(entries, *current)
			}
			descriptor := strings.Split(strings.TrimSuffix(trimmed, ":"), ",")[0]
			descriptor = strings.Trim(descriptor, " \"'")
			index := strings.LastIndex(descriptor, "@")
			if index <= 0 {
				current = nil
				continue
			}
			current = &yarnEntry{name: descriptor[:index], dependencies: map[string]string{}}
			section = ""
			continue
		}
		if current == nil {
			continue
		}
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") {
			if strings.HasPrefix(trimmed, "version ") {
				current.version = strings.Trim(strings.TrimPrefix(trimmed, "version "), "\"")
			}
			section = strings.TrimSuffix(trimmed, ":")
			continue
		}
		if section == "dependencies" && strings.HasPrefix(line, "    ") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				current.dependencies[strings.Trim(fields[0], "\"")] = strings.Trim(fields[1], "\"")
			}
		}
	}
	if current != nil {
		entries = append(entries, *current)
	}
	purls := map[string]string{}
	for _, entry := range entries {
		if _, found := purls[entry.name]; !found {
			purls[entry.name] = PURL("npm", entry.name, entry.version)
		}
	}
	components := make([]Component, 0, len(entries))
	for _, entry := range entries {
		if entry.version == "" {
			continue
		}
		component := npmComponent(entry.name, entry.version, "UNKNOWN", direct[entry.name], "", 2)
		if component.IsDirect {
			component.DependencyDepth = 1
		} else {
			for _, parent := range entries {
				if _, found := parent.dependencies[entry.name]; found {
					component.ParentPURL = purls[parent.name]
					break
				}
			}
		}
		components = append(components, component)
	}
	return components
}

func parsePnpmLock(data []byte) ([]Component, error) {
	var lock struct {
		Importers map[string]struct {
			Dependencies map[string]struct {
				Version string `yaml:"version"`
			} `yaml:"dependencies"`
			DevDependencies map[string]struct {
				Version string `yaml:"version"`
			} `yaml:"devDependencies"`
			OptionalDependencies map[string]struct {
				Version string `yaml:"version"`
			} `yaml:"optionalDependencies"`
		} `yaml:"importers"`
		Packages map[string]struct {
			Dependencies map[string]string `yaml:"dependencies"`
		} `yaml:"packages"`
		Snapshots map[string]struct {
			Dependencies map[string]string `yaml:"dependencies"`
		} `yaml:"snapshots"`
	}
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	direct := map[string]string{}
	if root, found := lock.Importers["."]; found {
		for _, dependencies := range []map[string]struct {
			Version string `yaml:"version"`
		}{root.Dependencies, root.DevDependencies, root.OptionalDependencies} {
			for name, pkg := range dependencies {
				direct[name] = cleanPnpmVersion(pkg.Version)
			}
		}
	}
	components := make([]Component, 0)
	purls := map[string]string{}
	addPackage := func(key string) {
		name, version := splitPnpmKey(key)
		if name == "" || version == "" {
			return
		}
		directVersion, isDirect := direct[name]
		isDirect = isDirect && (directVersion == version || directVersion == "")
		component := npmComponent(name, version, "UNKNOWN", isDirect, "", 2)
		if isDirect {
			component.DependencyDepth = 1
		}
		components = append(components, component)
		purls[key] = component.PURL
	}
	for key := range lock.Packages {
		addPackage(key)
	}
	for key := range lock.Snapshots {
		addPackage(key)
	}
	for i := range components {
		if components[i].IsDirect {
			continue
		}
		for parentKey, parent := range lock.Packages {
			version, found := parent.Dependencies[components[i].Name]
			if found && cleanPnpmVersion(version) == components[i].Version {
				components[i].ParentPURL = purls[parentKey]
				break
			}
		}
		if components[i].ParentPURL != "" {
			continue
		}
		for parentKey, parent := range lock.Snapshots {
			version, found := parent.Dependencies[components[i].Name]
			if found && cleanPnpmVersion(version) == components[i].Version {
				components[i].ParentPURL = purls[parentKey]
				break
			}
		}
	}
	return components, nil
}

func cleanPnpmVersion(version string) string {
	version = strings.SplitN(version, "(", 2)[0]
	version = strings.TrimPrefix(version, "npm:")
	return version
}

func splitPnpmKey(key string) (string, string) {
	key = strings.TrimPrefix(key, "/")
	index := strings.LastIndex(key, "@")
	if index <= 0 {
		return "", ""
	}
	return key[:index], cleanPnpmVersion(key[index+1:])
}
