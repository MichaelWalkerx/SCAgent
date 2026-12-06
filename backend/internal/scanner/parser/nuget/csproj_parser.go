package nuget

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"scagent/backend/internal/scanner/parser/component"
)

type propertyGroups []map[string]string

func (p *propertyGroups) UnmarshalXML(decoder *xml.Decoder, start xml.StartElement) error {
	values := map[string]string{}
	for {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		switch typed := token.(type) {
		case xml.StartElement:
			var value string
			if err := decoder.DecodeElement(&value, &typed); err != nil {
				return err
			}
			values[typed.Name.Local] = strings.TrimSpace(value)
		case xml.EndElement:
			if typed.Name == start.Name {
				*p = append(*p, values)
				return nil
			}
		}
	}
}

type packageReference struct {
	Include                string `xml:"Include,attr"`
	Update                 string `xml:"Update,attr"`
	Version                string `xml:"Version,attr"`
	VersionElement         string `xml:"Version"`
	VersionOverride        string `xml:"VersionOverride,attr"`
	VersionOverrideElement string `xml:"VersionOverride"`
	PrivateAssets          string `xml:"PrivateAssets,attr"`
	PrivateAssetsElement   string `xml:"PrivateAssets"`
	Condition              string `xml:"Condition,attr"`
}

type packageVersion struct {
	Include string `xml:"Include,attr"`
	Update  string `xml:"Update,attr"`
	Version string `xml:"Version,attr"`
	Value   string `xml:"Version"`
}

type projectFile struct {
	Properties propertyGroups     `xml:"PropertyGroup"`
	References []packageReference `xml:"ItemGroup>PackageReference"`
}

type packagesProps struct {
	Properties propertyGroups   `xml:"PropertyGroup"`
	Versions   []packageVersion `xml:"ItemGroup>PackageVersion"`
}

type projectContext struct {
	properties map[string]string
	central    map[string]string
}

var msbuildVariable = regexp.MustCompile(`\$\([A-Za-z_][A-Za-z0-9_.-]*\)`)

func parseProject(root, path, manifestPath string) ([]component.Component, error) {
	var project projectFile
	if err := decodeXML(path, &project); err != nil {
		return nil, err
	}
	context := loadProjectContext(root, filepath.Dir(path))
	for _, group := range project.Properties {
		for name, value := range group {
			context.properties[name] = value
		}
	}
	resolveProperties(context.properties)
	for name, version := range context.central {
		context.central[name] = resolveMSBuild(version, context.properties)
	}
	components := make([]component.Component, 0, len(project.References))
	for _, reference := range project.References {
		name := firstNonempty(reference.Include, reference.Update)
		if name == "" {
			continue
		}
		version := firstNonempty(reference.VersionOverride, reference.VersionOverrideElement, reference.Version, reference.VersionElement)
		if version == "" {
			version = context.central[name]
			if version == "" {
				for centralName, centralVersion := range context.central {
					if strings.EqualFold(centralName, name) {
						version = centralVersion
						break
					}
				}
			}
		}
		version = resolveMSBuild(strings.TrimSpace(version), context.properties)
		scope := "prod"
		if strings.EqualFold(strings.TrimSpace(firstNonempty(reference.PrivateAssets, reference.PrivateAssetsElement)), "all") {
			scope = "dev"
		}
		item := component.Component{Ecosystem: "nuget", Name: name, Version: version, IsDirect: true, ManifestPath: manifestPath, DependencyDepth: 1, Scope: scope, ResolutionSource: "STATIC_MANIFEST", Confidence: 1}
		if resolved, ok := component.ExactVersion(version); ok {
			item.Version = resolved
			item.PURL = component.PURL("nuget", name, resolved)
		} else if reference.Condition != "" {
			item.UnresolvedReason = "msbuild_condition"
		} else {
			item.UnresolvedReason = "msbuild_unresolved"
		}
		components = append(components, item)
	}
	return components, nil
}

func loadProjectContext(root, directory string) projectContext {
	context := projectContext{properties: map[string]string{}, central: map[string]string{}}
	ancestors := []string{}
	for current := directory; ; current = filepath.Dir(current) {
		ancestors = append(ancestors, current)
		if current == root || filepath.Dir(current) == current {
			break
		}
	}
	for left, right := 0, len(ancestors)-1; left < right; left, right = left+1, right-1 {
		ancestors[left], ancestors[right] = ancestors[right], ancestors[left]
	}
	for _, current := range ancestors {
		var build packagesProps
		if err := decodeXML(filepath.Join(current, "Directory.Build.props"), &build); err == nil {
			mergeProperties(context.properties, build.Properties)
		}
		var packages packagesProps
		if err := decodeXML(filepath.Join(current, "Directory.Packages.props"), &packages); err == nil {
			mergeProperties(context.properties, packages.Properties)
			for _, version := range packages.Versions {
				name := firstNonempty(version.Include, version.Update)
				if name != "" {
					context.central[name] = firstNonempty(version.Version, version.Value)
				}
			}
		}
	}
	return context
}

func mergeProperties(target map[string]string, groups []map[string]string) {
	for _, group := range groups {
		for name, value := range group {
			target[name] = value
		}
	}
}

func resolveProperties(properties map[string]string) {
	keys := make([]string, 0, len(properties))
	for key := range properties {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for pass := 0; pass < 10; pass++ {
		changed := false
		for _, key := range keys {
			resolved := resolveMSBuild(properties[key], properties)
			if resolved != properties[key] {
				properties[key] = resolved
				changed = true
			}
		}
		if !changed {
			break
		}
	}
}

func resolveMSBuild(value string, properties map[string]string) string {
	for pass := 0; pass < 10 && msbuildVariable.MatchString(value); pass++ {
		next := msbuildVariable.ReplaceAllStringFunc(value, func(variable string) string {
			name := strings.TrimSuffix(strings.TrimPrefix(variable, "$("), ")")
			if replacement, found := properties[name]; found {
				return replacement
			}
			return variable
		})
		if next == value {
			break
		}
		value = next
	}
	return strings.TrimSpace(value)
}

func decodeXML(path string, target interface{}) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return xml.NewDecoder(file).Decode(target)
}

func firstNonempty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
