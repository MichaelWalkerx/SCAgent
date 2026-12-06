package rust

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"scagent/backend/internal/scanner/parser/component"
)

type dependencySpec struct {
	Version   string
	Package   string
	Path      string
	Git       string
	Tag       string
	Rev       string
	Workspace bool
}

func (d *dependencySpec) UnmarshalTOML(value interface{}) error {
	switch typed := value.(type) {
	case string:
		d.Version = typed
		return nil
	case map[string]interface{}:
		d.Version = stringField(typed, "version")
		d.Package = stringField(typed, "package")
		d.Path = stringField(typed, "path")
		d.Git = stringField(typed, "git")
		d.Tag = stringField(typed, "tag")
		d.Rev = stringField(typed, "rev")
		d.Workspace, _ = typed["workspace"].(bool)
		return nil
	default:
		return fmt.Errorf("unsupported Cargo dependency declaration %T", value)
	}
}

func stringField(values map[string]interface{}, key string) string {
	value, _ := values[key].(string)
	return strings.TrimSpace(value)
}

type cargoManifest struct {
	Workspace struct {
		Dependencies map[string]dependencySpec `toml:"dependencies"`
	} `toml:"workspace"`
	Dependencies      map[string]dependencySpec `toml:"dependencies"`
	DevDependencies   map[string]dependencySpec `toml:"dev-dependencies"`
	BuildDependencies map[string]dependencySpec `toml:"build-dependencies"`
}

func readManifest(path string) (cargoManifest, error) {
	var manifest cargoManifest
	data, err := os.ReadFile(path)
	if err != nil {
		return manifest, err
	}
	_, err = toml.Decode(string(data), &manifest)
	return manifest, err
}

func workspaceDependencies(root, manifestPath string) map[string]dependencySpec {
	result := map[string]dependencySpec{}
	directory := filepath.Dir(manifestPath)
	ancestors := make([]string, 0)
	for current := directory; ; current = filepath.Dir(current) {
		ancestors = append(ancestors, current)
		if current == root {
			break
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
	}
	for left, right := 0, len(ancestors)-1; left < right; left, right = left+1, right-1 {
		ancestors[left], ancestors[right] = ancestors[right], ancestors[left]
	}
	for _, current := range ancestors {
		manifest, err := readManifest(filepath.Join(current, "Cargo.toml"))
		if err != nil {
			continue
		}
		for name, dependency := range manifest.Workspace.Dependencies {
			result[name] = dependency
		}
	}
	return result
}

func parseManifest(path, manifestPath string, workspace map[string]dependencySpec) ([]component.Component, error) {
	manifest, err := readManifest(path)
	if err != nil {
		return nil, err
	}
	components := make([]component.Component, 0)
	sections := []struct {
		scope        string
		dependencies map[string]dependencySpec
	}{{"prod", manifest.Dependencies}, {"dev", manifest.DevDependencies}, {"build", manifest.BuildDependencies}}
	for _, section := range sections {
		keys := make([]string, 0, len(section.dependencies))
		for key := range section.dependencies {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			dependency := mergeWorkspaceDependency(key, section.dependencies[key], workspace)
			if dependency.Path != "" {
				continue
			}
			name := dependency.Package
			if name == "" {
				name = key
			}
			version := dependency.Version
			gitCommit := ""
			if version == "" && dependency.Tag != "" {
				version = strings.TrimPrefix(dependency.Tag, "v")
			}
			if len(dependency.Rev) == 40 && isHex(dependency.Rev) {
				gitCommit = strings.ToLower(dependency.Rev)
			}
			item := component.Component{
				Ecosystem: "cargo", Name: name, Version: version, IsDirect: true,
				ManifestPath: manifestPath, DependencyDepth: 1, Scope: section.scope,
				ResolutionSource: "STATIC_MANIFEST", Confidence: 1, GitCommit: gitCommit,
			}
			if resolved, ok := component.ExactVersion(version); ok {
				item.Version = resolved
				item.PURL = component.PURL("cargo", name, resolved)
			} else {
				switch {
				case version != "":
					item.UnresolvedReason = "cargo_version_constraint"
				case dependency.Git != "" && dependency.Tag == "" && dependency.Rev == "":
					item.UnresolvedReason = "cargo_git_unpinned"
				default:
					item.UnresolvedReason = "cargo_version_missing"
				}
			}
			components = append(components, item)
		}
	}
	return components, nil
}

func mergeWorkspaceDependency(key string, dependency dependencySpec, workspace map[string]dependencySpec) dependencySpec {
	if !dependency.Workspace {
		return dependency
	}
	base := workspace[key]
	if dependency.Package != "" {
		base.Package = dependency.Package
	}
	if dependency.Version != "" {
		base.Version = dependency.Version
	}
	if dependency.Path != "" {
		base.Path = dependency.Path
	}
	if dependency.Git != "" {
		base.Git = dependency.Git
	}
	if dependency.Tag != "" {
		base.Tag = dependency.Tag
	}
	if dependency.Rev != "" {
		base.Rev = dependency.Rev
	}
	base.Workspace = true
	return base
}

func isHex(value string) bool {
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdefABCDEF", character) {
			return false
		}
	}
	return value != ""
}

// SourceSymbol converts a Cargo package name to its Rust source identifier.
func SourceSymbol(packageName string) string {
	return strings.ReplaceAll(packageName, "-", "_")
}
