package parser

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type JavaParser struct{}

func NewJavaParser() *JavaParser        { return &JavaParser{} }
func (p *JavaParser) Ecosystem() string { return "maven" }
func (p *JavaParser) Match(path string) bool {
	name := filepath.Base(path)
	return name == "pom.xml" || name == "gradle.lockfile" || name == "build.gradle" || name == "build.gradle.kts"
}
func (p *JavaParser) Parse(ctx context.Context, root, path string) ([]Component, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	switch filepath.Base(path) {
	case "pom.xml":
		return parsePOM(data)
	case "gradle.lockfile":
		return parseGradleLock(data)
	default:
		return parseGradle(data), nil
	}
}

type mavenProject struct {
	XMLName              xml.Name          `xml:"project"`
	GroupID              string            `xml:"groupId"`
	ArtifactID           string            `xml:"artifactId"`
	Version              string            `xml:"version"`
	Parent               mavenCoordinates  `xml:"parent"`
	Properties           mavenProperties   `xml:"properties"`
	Dependencies         []mavenDependency `xml:"dependencies>dependency"`
	DependencyManagement struct {
		Dependencies []mavenDependency `xml:"dependencies>dependency"`
	} `xml:"dependencyManagement"`
}
type mavenCoordinates struct {
	GroupID string `xml:"groupId"`
	Version string `xml:"version"`
}
type mavenDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Optional   string `xml:"optional"`
}
type mavenProperties struct{ Values map[string]string }

func (p *mavenProperties) UnmarshalXML(decoder *xml.Decoder, start xml.StartElement) error {
	p.Values = map[string]string{}
	for {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		switch value := token.(type) {
		case xml.StartElement:
			var content string
			if err := decoder.DecodeElement(&content, &value); err != nil {
				return err
			}
			p.Values[value.Name.Local] = strings.TrimSpace(content)
		case xml.EndElement:
			if value.Name == start.Name {
				return nil
			}
		}
	}
}

func parsePOM(data []byte) ([]Component, error) {
	var project mavenProject
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = false
	decoder.AutoClose = xml.HTMLAutoClose
	if err := decoder.Decode(&project); err != nil {
		return nil, err
	}
	if project.GroupID == "" {
		project.GroupID = project.Parent.GroupID
	}
	if project.Version == "" {
		project.Version = project.Parent.Version
	}
	properties := map[string]string{"project.groupId": project.GroupID, "project.version": project.Version, "pom.groupId": project.GroupID, "pom.version": project.Version}
	for key, value := range project.Properties.Values {
		properties[key] = value
	}
	managed := map[string]string{}
	for _, dependency := range project.DependencyManagement.Dependencies {
		version := resolveMaven(dependency.Version, properties)
		managed[dependency.GroupID+":"+dependency.ArtifactID] = version
	}
	components := make([]Component, 0)
	for _, dependency := range project.Dependencies {
		if dependency.Scope == "test" || dependency.Scope == "import" || dependency.Optional == "true" {
			continue
		}
		group := resolveMaven(dependency.GroupID, properties)
		artifact := resolveMaven(dependency.ArtifactID, properties)
		version := resolveMaven(dependency.Version, properties)
		if version == "" {
			version = resolveMaven(managed[dependency.GroupID+":"+dependency.ArtifactID], properties)
		}
		if group == "" || artifact == "" || version == "" || strings.Contains(version, "${") {
			continue
		}
		name := group + ":" + artifact
		components = append(components, Component{Ecosystem: "maven", Name: name, Version: version, PURL: PURL("maven", name, version), License: "UNKNOWN", IsDirect: true, DependencyDepth: 1})
	}
	return components, nil
}

func resolveMaven(value string, properties map[string]string) string {
	value = strings.TrimSpace(value)
	for i := 0; i < 10; i++ {
		replaced := regexp.MustCompile(`\$\{([^}]+)\}`).ReplaceAllStringFunc(value, func(match string) string {
			key := strings.TrimSuffix(strings.TrimPrefix(match, "${"), "}")
			if replacement, found := properties[key]; found {
				return replacement
			}
			return match
		})
		if replaced == value {
			break
		}
		value = replaced
	}
	return value
}

func parseGradleLock(data []byte) ([]Component, error) {
	components := make([]Component, 0)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		coordinate := strings.SplitN(line, "=", 2)[0]
		parts := strings.Split(coordinate, ":")
		if len(parts) != 3 {
			continue
		}
		name := parts[0] + ":" + parts[1]
		components = append(components, Component{Ecosystem: "maven", Name: name, Version: parts[2], PURL: PURL("maven", name, parts[2]), IsDirect: true, License: "UNKNOWN", DependencyDepth: 1})
	}
	return components, scanner.Err()
}

var gradleDependencyPattern = regexp.MustCompile(`(?m)(?:implementation|api|compileOnly|runtimeOnly)\s*\(?\s*['"]([^'":\s]+):([^'":\s]+):([^'":\s]+)['"]`)

func parseGradle(data []byte) []Component {
	matches := gradleDependencyPattern.FindAllSubmatch(data, -1)
	components := make([]Component, 0, len(matches))
	for _, match := range matches {
		name := string(match[1]) + ":" + string(match[2])
		version := string(match[3])
		components = append(components, Component{Ecosystem: "maven", Name: name, Version: version, PURL: PURL("maven", name, version), IsDirect: true, License: "UNKNOWN", DependencyDepth: 1})
	}
	return components
}
