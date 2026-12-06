package nuget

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
	locks, projects, legacy := []string{}, []string{}, []string{}
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			name := strings.ToLower(entry.Name())
			if path != root && map[string]bool{"bin": true, "obj": true, "packages": true, ".git": true}[name] {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		name := strings.ToLower(entry.Name())
		extension := filepath.Ext(name)
		switch {
		case name == "packages.lock.json" || strings.HasPrefix(name, "packages.") && strings.HasSuffix(name, ".lock.json"):
			locks = append(locks, path)
		case extension == ".csproj" || extension == ".fsproj" || extension == ".vbproj":
			projects = append(projects, path)
		case name == "packages.config":
			legacy = append(legacy, path)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	components := []component.Component{}
	lockedDirectories := map[string]bool{}
	for _, path := range locks {
		relative, _ := filepath.Rel(root, path)
		parsed, err := parseLock(path, filepath.ToSlash(relative))
		if err != nil {
			return nil, err
		}
		components = append(components, parsed...)
		lockedDirectories[filepath.Dir(path)] = true
	}
	for _, path := range projects {
		if lockedDirectories[filepath.Dir(path)] {
			continue
		}
		relative, _ := filepath.Rel(root, path)
		parsed, err := parseProject(root, path, filepath.ToSlash(relative))
		if err != nil {
			return nil, err
		}
		components = append(components, parsed...)
	}
	for _, path := range legacy {
		if lockedDirectories[filepath.Dir(path)] {
			continue
		}
		relative, _ := filepath.Rel(root, path)
		parsed, err := parseLegacy(path, filepath.ToSlash(relative))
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
		return item.UnresolvedReason == "msbuild_condition" || item.UnresolvedReason == "msbuild_unresolved"
	})
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return normalize(components), nil
}

func (s *Scanner) expand(ctx context.Context, components []component.Component) ([]component.Component, error) {
	if !s.options.EnableDepsDev {
		return []component.Component{}, nil
	}
	group, groupContext := errgroup.WithContext(ctx)
	group.SetLimit(s.options.DepsDevConc)
	var mutex sync.Mutex
	expanded := []component.Component{}
	for _, direct := range components {
		direct := direct
		if !direct.IsDirect || direct.PURL == "" || direct.ResolutionSource != "STATIC_MANIFEST" {
			continue
		}
		group.Go(func() error {
			graph, err := s.client.GetDependencies(groupContext, "nuget", direct.Name, direct.Version)
			if err != nil {
				return nil
			}
			dependencies, err := graph.Flatten("nuget", direct.Name, direct.Version)
			if err != nil {
				return nil
			}
			items := []component.Component{}
			for _, dependency := range dependencies {
				if _, ok := component.ExactVersion(dependency.Key.Version); !ok {
					continue
				}
				parent := ""
				if dependency.Parent != nil {
					parent = component.PURL("nuget", dependency.Parent.Name, dependency.Parent.Version)
				}
				items = append(items, component.Component{Ecosystem: "nuget", Name: dependency.Key.Name, Version: dependency.Key.Version, PURL: component.PURL("nuget", dependency.Key.Name, dependency.Key.Version), IsDirect: false, ManifestPath: direct.ManifestPath, ParentPURL: parent, DependencyDepth: int16(dependency.Depth), Scope: direct.Scope, ResolutionSource: "DEPS_DEV", Confidence: 1})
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
		key := item.Ecosystem + "\x00" + strings.ToLower(item.Name) + "\x00" + item.Version + "\x00" + item.ManifestPath
		if current, found := unique[key]; found {
			direct := current.IsDirect || item.IsDirect
			if item.DependencyDepth > 0 && (current.DependencyDepth == 0 || item.DependencyDepth < current.DependencyDepth) {
				current.DependencyDepth = item.DependencyDepth
			}
			if direct {
				current.IsDirect = true
				current.ParentPURL = ""
				current.DependencyDepth = 1
			} else if current.ParentPURL == "" {
				current.ParentPURL = item.ParentPURL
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
		return strings.ToLower(result[i].Name)+"@"+result[i].Version < strings.ToLower(result[j].Name)+"@"+result[j].Version
	})
	return result
}
