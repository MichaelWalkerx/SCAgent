package rust

import (
	"context"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"
	"scagent/backend/internal/scanner/parser/component"
	"scagent/backend/internal/scanner/parser/depsdev"
)

type ScanOptions = component.ScanOptions

type Scanner struct {
	options ScanOptions
	client  *depsdev.Client
}

func DefaultScanOptions() ScanOptions { return component.DefaultScanOptions() }

func NewScanner(options ScanOptions) *Scanner {
	options = component.NormalizeScanOptions(options)
	return &Scanner{options: options, client: depsdev.NewClient(options.DepsDevBaseURL, options.HTTPClient)}
}

func (s *Scanner) Scan(ctx context.Context, rootDirectory string) ([]component.Component, error) {
	root, err := filepath.Abs(rootDirectory)
	if err != nil {
		return nil, err
	}
	locks, manifests := make([]string, 0), make([]string, 0)
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && (entry.Name() == "target" || entry.Name() == ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		switch entry.Name() {
		case "Cargo.lock":
			locks = append(locks, path)
		case "Cargo.toml":
			manifests = append(manifests, path)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	sort.Strings(locks)
	sort.Strings(manifests)
	components := make([]component.Component, 0)
	for _, path := range locks {
		manifestPath := filepath.Join(filepath.Dir(path), "Cargo.toml")
		direct := []component.Component{}
		relative, _ := filepath.Rel(root, manifestPath)
		parsed, parseErr := parseManifest(manifestPath, filepath.ToSlash(relative), workspaceDependencies(root, manifestPath))
		if parseErr == nil {
			direct = parsed
		}
		relativeLock, _ := filepath.Rel(root, path)
		result, parseErr := parseLock(path, filepath.ToSlash(relativeLock), direct)
		if parseErr != nil {
			return nil, parseErr
		}
		components = append(components, result.Components...)
	}
	for _, path := range manifests {
		if hasAncestorFile(root, filepath.Dir(path), "Cargo.lock") {
			continue
		}
		relative, _ := filepath.Rel(root, path)
		parsed, err := parseManifest(path, filepath.ToSlash(relative), workspaceDependencies(root, path))
		if err != nil {
			return nil, err
		}
		components = append(components, parsed...)
	}
	expanded, err := s.expand(ctx, components)
	if err != nil {
		return nil, err
	}
	components = append(components, expanded...)
	components, err = component.ResolveUnresolved(ctx, root, components, s.options.AIResolver, func(item component.Component) bool {
		return item.UnresolvedReason == "cargo_git_unpinned" || item.UnresolvedReason == "cargo_version_missing"
	})
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return normalize(components), nil
}

func hasAncestorFile(root, directory, name string) bool {
	for current := directory; ; current = filepath.Dir(current) {
		if matches, err := filepath.Glob(filepath.Join(current, name)); err == nil && len(matches) == 1 {
			return true
		}
		if current == root {
			return false
		}
		parent := filepath.Dir(current)
		if parent == current {
			return false
		}
	}
}

func (s *Scanner) expand(ctx context.Context, components []component.Component) ([]component.Component, error) {
	if !s.options.EnableDepsDev {
		return []component.Component{}, nil
	}
	group, groupContext := errgroup.WithContext(ctx)
	group.SetLimit(s.options.DepsDevConc)
	var mutex sync.Mutex
	expanded := make([]component.Component, 0)
	for _, direct := range components {
		direct := direct
		if !direct.IsDirect || direct.PURL == "" || direct.ResolutionSource != "STATIC_MANIFEST" {
			continue
		}
		group.Go(func() error {
			graph, err := s.client.GetDependencies(groupContext, "cargo", direct.Name, direct.Version)
			if err != nil {
				return nil
			}
			dependencies, err := graph.Flatten("cargo", direct.Name, direct.Version)
			if err != nil {
				return nil
			}
			items := make([]component.Component, 0, len(dependencies))
			for _, dependency := range dependencies {
				if _, ok := component.ExactVersion(dependency.Key.Version); !ok {
					continue
				}
				parent := ""
				if dependency.Parent != nil {
					parent = component.PURL("cargo", dependency.Parent.Name, dependency.Parent.Version)
				}
				items = append(items, component.Component{
					Ecosystem: "cargo", Name: dependency.Key.Name, Version: dependency.Key.Version,
					PURL: component.PURL("cargo", dependency.Key.Name, dependency.Key.Version), IsDirect: false,
					ManifestPath: direct.ManifestPath, ParentPURL: parent, DependencyDepth: int16(dependency.Depth),
					Scope: direct.Scope, ResolutionSource: "DEPS_DEV", Confidence: 1,
				})
			}
			mutex.Lock()
			expanded = append(expanded, items...)
			mutex.Unlock()
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}
	return expanded, nil
}

func normalize(components []component.Component) []component.Component {
	unique := map[string]component.Component{}
	for _, item := range components {
		if item.Name == "" {
			continue
		}
		key := item.Ecosystem + "\x00" + strings.ToLower(item.Name) + "\x00" + item.Version + "\x00" + item.ManifestPath + "\x00" + item.ParentPURL
		if current, found := unique[key]; found {
			current.IsDirect = current.IsDirect || item.IsDirect
			if current.DependencyDepth > item.DependencyDepth {
				current.DependencyDepth = item.DependencyDepth
			}
			if current.ResolutionSource != "LOCKFILE" && item.ResolutionSource == "LOCKFILE" {
				current.ResolutionSource = item.ResolutionSource
			}
			unique[key] = current
		} else {
			unique[key] = item
		}
	}
	result := make([]component.Component, 0, len(unique))
	for _, item := range unique {
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ManifestPath != result[j].ManifestPath {
			return result[i].ManifestPath < result[j].ManifestPath
		}
		return result[i].Name+"@"+result[i].Version+result[i].ParentPURL < result[j].Name+"@"+result[j].Version+result[j].ParentPURL
	})
	return result
}
