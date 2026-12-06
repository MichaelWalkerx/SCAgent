package depsdev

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

type VersionKey struct {
	System  string `json:"system"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Node struct {
	VersionKey VersionKey `json:"versionKey"`
	Relation   string     `json:"relation"`
}

type Edge struct {
	FromNode int `json:"fromNode"`
	ToNode   int `json:"toNode"`
}

type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

type Dependency struct {
	Key    VersionKey
	Parent *VersionKey
	Depth  int
}

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

type cacheEntry struct {
	graph     Graph
	expiresAt time.Time
}

var graphCache sync.Map

func NewClient(baseURL string, httpClient *http.Client) *Client {
	if baseURL == "" {
		baseURL = "https://api.deps.dev/v3"
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), HTTPClient: httpClient}
}

func (c *Client) GetDependencies(ctx context.Context, system, name, version string) (Graph, error) {
	var graph Graph
	cacheKey := c.BaseURL + "\x00" + system + "\x00" + strings.ToLower(name) + "\x00" + version
	if cached, found := graphCache.Load(cacheKey); found && time.Now().Before(cached.(cacheEntry).expiresAt) {
		return cached.(cacheEntry).graph, nil
	}
	requestURL := c.BaseURL + "/systems/" + url.PathEscape(system) + "/packages/" + url.PathEscape(name) + "/versions/" + url.PathEscape(version) + ":dependencies"
	requestContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, requestURL, nil)
	if err != nil {
		return graph, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := c.HTTPClient.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return graph, ctx.Err()
		}
		return graph, fmt.Errorf("deps.dev 网络请求失败：%s:%s@%s", system, name, version)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return graph, fmt.Errorf("deps.dev %s:%s@%s 返回 HTTP %d", system, name, version, response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 32<<20)).Decode(&graph); err != nil {
		return graph, fmt.Errorf("deps.dev 响应 JSON 无效：%w", err)
	}
	graphCache.Store(cacheKey, cacheEntry{graph: graph, expiresAt: time.Now().Add(24 * time.Hour)})
	return graph, nil
}

// Flatten returns transitive dependencies in breadth-first order. The root
// package itself is excluded; each returned node retains its nearest parent.
func (g Graph) Flatten(system, name, version string) ([]Dependency, error) {
	if len(g.Nodes) == 0 {
		return []Dependency{}, nil
	}
	root := -1
	for index, node := range g.Nodes {
		if node.Relation == "SELF" && strings.EqualFold(node.VersionKey.Name, name) && node.VersionKey.Version == version {
			root = index
			break
		}
	}
	if root < 0 {
		for index, node := range g.Nodes {
			if strings.EqualFold(node.VersionKey.Name, name) && node.VersionKey.Version == version {
				root = index
				break
			}
		}
	}
	if root < 0 {
		return nil, fmt.Errorf("deps.dev 响应缺少 %s:%s@%s 的根节点", system, name, version)
	}
	adjacency := map[int][]int{}
	for _, edge := range g.Edges {
		if edge.FromNode >= 0 && edge.FromNode < len(g.Nodes) && edge.ToNode >= 0 && edge.ToNode < len(g.Nodes) {
			adjacency[edge.FromNode] = append(adjacency[edge.FromNode], edge.ToNode)
		}
	}
	type visit struct {
		node   int
		parent *VersionKey
		depth  int
	}
	queue := []visit{{node: root, depth: 1}}
	visited := map[int]bool{root: true}
	result := make([]Dependency, 0)
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, child := range adjacency[current.node] {
			if visited[child] {
				continue
			}
			visited[child] = true
			key := g.Nodes[child].VersionKey
			if key.System == "" {
				key.System = system
			}
			parent := g.Nodes[current.node].VersionKey
			depth := current.depth + 1
			result = append(result, Dependency{Key: key, Parent: &parent, Depth: depth})
			queue = append(queue, visit{node: child, parent: &key, depth: depth})
		}
	}
	return result, nil
}
