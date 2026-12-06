package rust

import (
	"os"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"scagent/backend/internal/scanner/parser/component"
)

type lockPackage struct {
	Name         string   `toml:"name"`
	Version      string   `toml:"version"`
	Source       string   `toml:"source"`
	Dependencies []string `toml:"dependencies"`
}

type lockFile struct {
	Packages []lockPackage `toml:"package"`
}

type lockResult struct {
	Components     []component.Component
	InternalCrates map[string]struct{}
}

func parseLock(path, manifestPath string, direct []component.Component) (lockResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return lockResult{}, err
	}
	var lock lockFile
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return lockResult{}, err
	}
	internal := map[string]struct{}{}
	external := make([]lockPackage, 0)
	externalByName := map[string][]int{}
	for _, item := range lock.Packages {
		key := item.Name + "@" + item.Version
		if strings.TrimSpace(item.Source) == "" {
			internal[key] = struct{}{}
			internal[item.Name] = struct{}{}
			continue
		}
		index := len(external)
		external = append(external, item)
		externalByName[item.Name] = append(externalByName[item.Name], index)
	}
	resolve := func(reference string) int {
		name, version := parseDependencyReference(reference)
		matched := -1
		for _, index := range externalByName[name] {
			if version != "" && external[index].Version != version {
				continue
			}
			if version == "" && matched >= 0 {
				return -1
			}
			matched = index
		}
		return matched
	}
	directDepth := map[int]int{}
	for _, item := range lock.Packages {
		if strings.TrimSpace(item.Source) != "" {
			continue
		}
		for _, reference := range item.Dependencies {
			if index := resolve(reference); index >= 0 {
				directDepth[index] = 1
			}
		}
	}
	manifestByName := map[string]component.Component{}
	for _, item := range direct {
		manifestByName[item.Name] = item
		for index := range external {
			if external[index].Name == item.Name && (item.Version == "" || external[index].Version == item.Version) {
				directDepth[index] = 1
			}
		}
	}
	adjacency := map[int][]int{}
	parents := map[int][]int{}
	for index, item := range external {
		for _, reference := range item.Dependencies {
			child := resolve(reference)
			if child < 0 || child == index {
				continue
			}
			adjacency[index] = append(adjacency[index], child)
			parents[child] = append(parents[child], index)
		}
	}
	depths := map[int]int{}
	queue := make([]int, 0, len(directDepth))
	for index := range directDepth {
		depths[index] = 1
		queue = append(queue, index)
	}
	sort.Ints(queue)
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
	result := lockResult{InternalCrates: internal, Components: make([]component.Component, 0, len(external))}
	for index, item := range external {
		depth := depths[index]
		isDirect := depth == 1
		if depth == 0 {
			depth = 2
		}
		parent := ""
		if !isDirect && len(parents[index]) > 0 {
			parentIndexes := append([]int(nil), parents[index]...)
			sort.Slice(parentIndexes, func(i, j int) bool {
				left, right := external[parentIndexes[i]], external[parentIndexes[j]]
				return left.Name+"@"+left.Version < right.Name+"@"+right.Version
			})
			parentPackage := external[parentIndexes[0]]
			parent = component.PURL("cargo", parentPackage.Name, parentPackage.Version)
		}
		scope := "prod"
		if manifest, found := manifestByName[item.Name]; found && manifest.Scope != "" {
			scope = manifest.Scope
		}
		if isDirect {
			depth = 1
		}
		result.Components = append(result.Components, component.Component{
			Ecosystem: "cargo", Name: item.Name, Version: item.Version,
			PURL: component.PURL("cargo", item.Name, item.Version), IsDirect: isDirect,
			ManifestPath: manifestPath, ParentPURL: parent, DependencyDepth: int16(depth),
			Scope: scope, ResolutionSource: "LOCKFILE", Confidence: 1,
		})
	}
	return result, nil
}

func parseDependencyReference(reference string) (string, string) {
	fields := strings.Fields(strings.TrimSpace(reference))
	if len(fields) == 0 {
		return "", ""
	}
	name, version := fields[0], ""
	if len(fields) > 1 && !strings.HasPrefix(fields[1], "(") {
		version = fields[1]
	}
	return name, version
}
