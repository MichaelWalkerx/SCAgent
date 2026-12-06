package cpp

import (
	"encoding/json"
	"os"
	"strings"

	"scagent/backend/internal/scanner/parser/component"
)

type vcpkgVersion struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	VersionString string `json:"version-string"`
	VersionSemver string `json:"version-semver"`
}

func parseVcpkg(path, manifestPath string) ([]component.Component, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var manifest struct {
		BuiltinBaseline string            `json:"builtin-baseline"`
		Dependencies    []json.RawMessage `json:"dependencies"`
		Overrides       []vcpkgVersion    `json:"overrides"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, err
	}
	overrides := map[string]string{}
	for _, item := range manifest.Overrides {
		version := firstNonempty(item.Version, item.VersionString, item.VersionSemver)
		if item.Name != "" && version != "" {
			overrides[strings.ToLower(item.Name)] = version
		}
	}
	components := []component.Component{}
	for _, raw := range manifest.Dependencies {
		var name string
		var dependency vcpkgVersion
		if err := json.Unmarshal(raw, &name); err != nil {
			var object struct {
				Name          string `json:"name"`
				Version       string `json:"version"`
				VersionString string `json:"version-string"`
				VersionSemver string `json:"version-semver"`
				Minimum       string `json:"version>="`
			}
			if err := json.Unmarshal(raw, &object); err != nil {
				return nil, err
			}
			name = object.Name
			dependency = vcpkgVersion{Name: object.Name, Version: firstNonempty(object.Minimum, object.Version), VersionString: object.VersionString, VersionSemver: object.VersionSemver}
		}
		if name == "" {
			continue
		}
		version := overrides[strings.ToLower(name)]
		overridden := version != ""
		if version == "" {
			version = firstNonempty(dependency.Version, dependency.VersionString, dependency.VersionSemver)
		}
		item := component.Component{Ecosystem: "generic", Name: name, Version: version, IsDirect: true, ManifestPath: manifestPath, DependencyDepth: 1, Scope: "prod", ResolutionSource: "STATIC_MANIFEST", Confidence: 1}
		if overridden {
			item.PURL = component.ResolvedPURL("generic", name, version)
		} else if exact, ok := component.ExactVersion(version); ok && dependency.Version == version && !strings.Contains(string(raw), "version>=") {
			item.Version = exact
			item.PURL = component.PURL("generic", name, exact)
		} else if version != "" {
			item.UnresolvedReason = "vcpkg_minimum_version"
		} else if manifest.BuiltinBaseline != "" {
			item.UnresolvedReason = "vcpkg_baseline_only"
		} else {
			item.UnresolvedReason = "vcpkg_no_version"
		}
		components = append(components, item)
	}
	return components, nil
}

func firstNonempty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
