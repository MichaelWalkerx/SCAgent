package nuget

import (
	"encoding/json"
	"os"
	"sort"
	"strings"

	"scagent/backend/internal/scanner/parser/component"
)

type lockNode struct {
	Type         string            `json:"type"`
	Requested    string            `json:"requested"`
	Resolved     string            `json:"resolved"`
	Dependencies map[string]string `json:"dependencies"`
}

type lockDocument struct {
	Dependencies map[string]map[string]lockNode `json:"dependencies"`
}

func parseLock(path, manifestPath string) ([]component.Component, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var document lockDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	frameworks := make([]string, 0, len(document.Dependencies))
	for framework := range document.Dependencies {
		frameworks = append(frameworks, framework)
	}
	sort.Strings(frameworks)
	components := make([]component.Component, 0)
	for _, framework := range frameworks {
		components = append(components, parseFramework(document.Dependencies[framework], manifestPath)...)
	}
	return normalize(components), nil
}

func parseFramework(nodes map[string]lockNode, manifestPath string) []component.Component {
	adjacency := map[string][]string{}
	parents := map[string][]string{}
	depths := map[string]int{}
	queue := []string{}
	for name, node := range nodes {
		for child := range node.Dependencies {
			if _, found := nodes[child]; !found {
				continue
			}
			adjacency[name] = append(adjacency[name], child)
			if !strings.EqualFold(node.Type, "Project") {
				parents[child] = append(parents[child], name)
			}
		}
		if strings.EqualFold(node.Type, "Direct") {
			depths[name] = 1
			queue = append(queue, name)
		} else if strings.EqualFold(node.Type, "Project") {
			depths[name] = 0
			queue = append(queue, name)
		}
	}
	sort.Strings(queue)
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, child := range adjacency[current] {
			depth := depths[current] + 1
			if previous, found := depths[child]; found && previous <= depth {
				continue
			}
			depths[child] = depth
			queue = append(queue, child)
		}
	}
	names := make([]string, 0, len(nodes))
	for name := range nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	components := make([]component.Component, 0, len(nodes))
	for _, name := range names {
		node := nodes[name]
		if strings.EqualFold(node.Type, "Project") {
			continue
		}
		direct := strings.EqualFold(node.Type, "Direct") || depths[name] == 1
		depth := depths[name]
		if direct {
			depth = 1
		} else if depth < 2 {
			depth = 2
		}
		parent := ""
		if !direct {
			candidates := append([]string(nil), parents[name]...)
			sort.Strings(candidates)
			if len(candidates) > 0 {
				parentNode := nodes[candidates[0]]
				parent = component.PURL("nuget", candidates[0], parentNode.Resolved)
			}
		}
		version := strings.TrimSpace(node.Resolved)
		item := component.Component{
			Ecosystem: "nuget", Name: name, Version: version,
			PURL: component.ResolvedPURL("nuget", name, version), IsDirect: direct,
			ManifestPath: manifestPath, ParentPURL: parent, DependencyDepth: int16(depth),
			Scope: "prod", ResolutionSource: "LOCKFILE", Confidence: 1,
		}
		if version == "" {
			item.UnresolvedReason = "nuget_lock_missing_resolved"
		}
		components = append(components, item)
	}
	return components
}
