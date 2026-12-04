package maven

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type depsDevGraph struct {
	Nodes []struct {
		VersionKey struct {
			System  string `json:"system"`
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"versionKey"`
		Relation string `json:"relation"`
	} `json:"nodes"`
	Edges []struct {
		FromNode int `json:"fromNode"`
		ToNode   int `json:"toNode"`
	} `json:"edges"`
}

type depsDevCacheEntry struct {
	graph     depsDevGraph
	expiresAt time.Time
}

var depsDevCache sync.Map

type depsDevClient struct {
	baseURL string
	client  *http.Client
}

func (c *depsDevClient) expand(ctx context.Context, direct directDependency, internal map[string]struct{}) ([]ResolvedComponent, error) {
	graph, err := c.getDependencies(ctx, direct.component.GroupID, direct.component.ArtifactID, direct.component.Version)
	if err != nil {
		return nil, err
	}
	if len(graph.Nodes) == 0 {
		return []ResolvedComponent{}, nil
	}
	rootIndex := -1
	expectedName := direct.component.GroupID + ":" + direct.component.ArtifactID
	for index, node := range graph.Nodes {
		if node.Relation == "SELF" && node.VersionKey.Name == expectedName && node.VersionKey.Version == direct.component.Version {
			rootIndex = index
			break
		}
	}
	if rootIndex < 0 {
		for index, node := range graph.Nodes {
			if node.VersionKey.Name == expectedName && node.VersionKey.Version == direct.component.Version {
				rootIndex = index
				break
			}
		}
	}
	if rootIndex < 0 {
		return nil, fmt.Errorf("deps.dev 响应缺少 %s@%s 的 SELF 节点", expectedName, direct.component.Version)
	}
	adjacency := map[int][]int{}
	for _, edge := range graph.Edges {
		if edge.FromNode >= 0 && edge.ToNode >= 0 && edge.FromNode < len(graph.Nodes) && edge.ToNode < len(graph.Nodes) {
			adjacency[edge.FromNode] = append(adjacency[edge.FromNode], edge.ToNode)
		}
	}
	type visit struct {
		nodeIndex int
		parent    string
		depth     int
	}
	queue := []visit{{nodeIndex: rootIndex, parent: direct.component.PURL, depth: 1}}
	visited := map[int]bool{rootIndex: true}
	components := make([]ResolvedComponent, 0)
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, childIndex := range adjacency[current.nodeIndex] {
			if visited[childIndex] {
				continue
			}
			visited[childIndex] = true
			node := graph.Nodes[childIndex]
			name := node.VersionKey.Name
			if excludedBy(name, direct.exclusions) {
				continue
			}
			parts := strings.SplitN(name, ":", 2)
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				continue
			}
			purl := packageURL(parts[0], parts[1], node.VersionKey.Version)
			depth := current.depth + 1
			_, isInternal := internal[name]
			if !isInternal {
				reason := ""
				if node.VersionKey.Version == "" || strings.Contains(node.VersionKey.Version, "${") {
					reason = "deps.dev 返回了未确定版本"
				}
				components = append(components, ResolvedComponent{
					GroupID: parts[0], ArtifactID: parts[1], Version: node.VersionKey.Version,
					Scope: "compile", PURL: purl, ManifestPath: direct.component.ManifestPath,
					ParentPURL: current.parent, Depth: depth, IsDirect: false,
					ResolutionSource: SourceDepsDev, Confidence: 1, UnresolvedReason: reason,
				})
			}
			nextParent := purl
			if isInternal {
				nextParent = current.parent
			}
			queue = append(queue, visit{nodeIndex: childIndex, parent: nextParent, depth: depth})
		}
	}
	return components, nil
}

func (c *depsDevClient) getDependencies(ctx context.Context, group, artifact, version string) (depsDevGraph, error) {
	var graph depsDevGraph
	cacheKey := c.baseURL + "\x00maven:" + group + ":" + artifact + ":" + version
	if cached, found := depsDevCache.Load(cacheKey); found && time.Now().Before(cached.(depsDevCacheEntry).expiresAt) {
		return cached.(depsDevCacheEntry).graph, nil
	}
	name := strings.ReplaceAll(url.PathEscape(group+":"+artifact), ":", "%3A")
	requestURL := strings.TrimRight(c.baseURL, "/") + "/systems/maven/packages/" + name + "/versions/" + url.PathEscape(version) + ":dependencies"
	requestContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, requestURL, nil)
	if err != nil {
		return graph, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return graph, ctx.Err()
		}
		return graph, fmt.Errorf("deps.dev 网络请求失败：%s:%s:%s", group, artifact, version)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return graph, fmt.Errorf("deps.dev %s:%s:%s 返回 HTTP %d", group, artifact, version, response.StatusCode)
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 32<<20))
	if err := decoder.Decode(&graph); err != nil {
		return graph, fmt.Errorf("deps.dev 响应 JSON 无效：%w", err)
	}
	depsDevCache.Store(cacheKey, depsDevCacheEntry{graph: graph, expiresAt: time.Now().Add(24 * time.Hour)})
	return graph, nil
}
