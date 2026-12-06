package cpp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"scagent/backend/internal/scanner/parser/component"
)

type conanLock struct {
	Version       string   `json:"version"`
	Requires      []string `json:"requires"`
	BuildRequires []string `json:"build_requires"`
	GraphLock     struct {
		Nodes map[string]struct {
			Ref      string   `json:"ref"`
			Requires []string `json:"requires"`
		} `json:"nodes"`
	} `json:"graph_lock"`
}

func parseConan(path, manifestPath string) ([]component.Component, error) {
	switch strings.ToLower(filepath.Base(path)) {
	case "conan.lock":
		return parseConanLock(path, manifestPath)
	case "conanfile.txt":
		return parseConanText(path, manifestPath)
	default:
		return parseConanPython(path, manifestPath)
	}
}

func parseConanLock(path, manifestPath string) ([]component.Component, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lock conanLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	if len(lock.GraphLock.Nodes) == 0 {
		components := make([]component.Component, 0, len(lock.Requires)+len(lock.BuildRequires))
		for _, entry := range lock.Requires {
			components = appendConanReference(components, entry, "prod", "", 1, manifestPath)
		}
		for _, entry := range lock.BuildRequires {
			components = appendConanReference(components, entry, "build", "", 1, manifestPath)
		}
		for index := range components {
			components[index].ResolutionSource = "LOCKFILE"
		}
		return components, nil
	}
	nodes := lock.GraphLock.Nodes
	incoming := map[string]int{}
	for _, node := range nodes {
		for _, child := range node.Requires {
			incoming[child]++
		}
	}
	depths := map[string]int{}
	queue := []string{}
	for id, node := range nodes {
		if incoming[id] == 0 {
			_, version := splitConanReference(node.Ref)
			if version == "" {
				depths[id] = 0
			} else {
				depths[id] = 1
			}
			queue = append(queue, id)
		}
	}
	sort.Strings(queue)
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, child := range nodes[current].Requires {
			depth := depths[current] + 1
			if previous, found := depths[child]; found && previous <= depth {
				continue
			}
			depths[child] = depth
			queue = append(queue, child)
		}
	}
	ids := make([]string, 0, len(nodes))
	for id := range nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	components := []component.Component{}
	for _, id := range ids {
		name, version := splitConanReference(nodes[id].Ref)
		if name == "" || version == "" {
			continue
		}
		depth := depths[id]
		if depth < 1 {
			depth = 2
		}
		parent := ""
		if depth > 1 {
			parentIDs := []string{}
			for parentID, parentNode := range nodes {
				for _, child := range parentNode.Requires {
					if child == id && splitConanName(parentNode.Ref) != "" {
						parentIDs = append(parentIDs, parentID)
						break
					}
				}
			}
			sort.Strings(parentIDs)
			if len(parentIDs) > 0 {
				parentRef := nodes[parentIDs[0]].Ref
				parentName, parentVersion := splitConanReference(parentRef)
				parent = component.PURL("conan", parentName, parentVersion)
			}
		}
		components = append(components, component.Component{Ecosystem: "conan", Name: name, Version: version, PURL: component.PURL("conan", name, version), IsDirect: depth == 1, ManifestPath: manifestPath, ParentPURL: parent, DependencyDepth: int16(depth), Scope: "prod", ResolutionSource: "LOCKFILE", Confidence: 1})
	}
	return components, nil
}

func parseConanText(path, manifestPath string) ([]component.Component, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	components := []component.Component{}
	scope := ""
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section := strings.ToLower(strings.Trim(line, "[]"))
			switch section {
			case "requires":
				scope = "prod"
			case "tool_requires", "build_requires":
				scope = "build"
			default:
				scope = ""
			}
			continue
		}
		if scope != "" {
			components = appendConanReference(components, line, scope, "", 1, manifestPath)
		}
	}
	return components, nil
}

var (
	conanRequiresBlock = regexp.MustCompile(`(?s)\brequires\s*=\s*[\(\[](.*?)[\)\]]`)
	conanCall          = regexp.MustCompile(`(?s)self\.(tool_requires|build_requires|requires)\s*\(\s*["']([^"']+)["']`)
	quotedValue        = regexp.MustCompile(`["']([^"']+)["']`)
)

func parseConanPython(path, manifestPath string) ([]component.Component, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	content := string(data)
	components := []component.Component{}
	for _, match := range conanRequiresBlock.FindAllStringSubmatch(content, -1) {
		for _, value := range quotedValue.FindAllStringSubmatch(match[1], -1) {
			components = appendConanReference(components, value[1], "prod", "", 1, manifestPath)
		}
	}
	for _, match := range conanCall.FindAllStringSubmatch(content, -1) {
		scope := "prod"
		if match[1] != "requires" {
			scope = "build"
		}
		components = appendConanReference(components, match[2], scope, "", 1, manifestPath)
	}
	return components, nil
}

func appendConanReference(components []component.Component, reference, scope, parent string, depth int, manifestPath string) []component.Component {
	name, version := splitConanReference(reference)
	if name == "" {
		return components
	}
	item := component.Component{Ecosystem: "conan", Name: name, Version: version, IsDirect: parent == "", ManifestPath: manifestPath, ParentPURL: parent, DependencyDepth: int16(depth), Scope: scope, ResolutionSource: "STATIC_MANIFEST", Confidence: 1}
	item.PURL = component.ResolvedPURL("conan", name, version)
	if version == "" {
		item.UnresolvedReason = "conan_version_missing"
	}
	return append(components, item)
}

func splitConanReference(reference string) (string, string) {
	value := strings.TrimSpace(strings.Trim(reference, "\"'"))
	value = strings.SplitN(value, "#", 2)[0]
	value = strings.SplitN(value, "%", 2)[0]
	value = strings.SplitN(value, "@", 2)[0]
	parts := strings.SplitN(value, "/", 2)
	if len(parts) != 2 {
		return strings.TrimSpace(value), ""
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
}

func splitConanName(reference string) string {
	name, _ := splitConanReference(reference)
	return name
}
