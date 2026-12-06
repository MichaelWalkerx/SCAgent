package cpp

import (
	"context"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"scagent/backend/internal/scanner/parser/component"
)

type ScanOptions = component.ScanOptions

type Scanner struct {
	options ScanOptions
}

func DefaultScanOptions() ScanOptions { return component.DefaultScanOptions() }
func NewScanner(options ScanOptions) *Scanner {
	return &Scanner{options: component.NormalizeScanOptions(options)}
}

func (s *Scanner) Scan(ctx context.Context, rootDirectory string) ([]component.Component, error) {
	root, err := filepath.Abs(rootDirectory)
	if err != nil {
		return nil, err
	}
	locks, conanfiles, vcpkg, cmake := []string{}, []string{}, []string{}, []string{}
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			name := strings.ToLower(entry.Name())
			if path != root && (map[string]bool{"build": true, "out": true, "vcpkg_installed": true, ".git": true}[name] || strings.HasPrefix(name, "cmake-build-")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		name := strings.ToLower(entry.Name())
		switch {
		case name == "conan.lock":
			locks = append(locks, path)
		case name == "conanfile.txt" || name == "conanfile.py":
			conanfiles = append(conanfiles, path)
		case name == "vcpkg.json":
			vcpkg = append(vcpkg, path)
		case name == "cmakelists.txt" || strings.HasSuffix(name, ".cmake"):
			cmake = append(cmake, path)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	components := []component.Component{}
	lockedDirectories := map[string]bool{}
	for _, path := range locks {
		relative, _ := filepath.Rel(root, path)
		parsed, err := parseConan(path, filepath.ToSlash(relative))
		if err != nil {
			return nil, err
		}
		components = append(components, parsed...)
		lockedDirectories[filepath.Dir(path)] = true
	}
	for _, path := range conanfiles {
		if lockedDirectories[filepath.Dir(path)] {
			continue
		}
		relative, _ := filepath.Rel(root, path)
		parsed, err := parseConan(path, filepath.ToSlash(relative))
		if err != nil {
			return nil, err
		}
		components = append(components, parsed...)
	}
	for _, path := range vcpkg {
		relative, _ := filepath.Rel(root, path)
		parsed, err := parseVcpkg(path, filepath.ToSlash(relative))
		if err != nil {
			return nil, err
		}
		components = append(components, parsed...)
	}
	for _, path := range cmake {
		relative, _ := filepath.Rel(root, path)
		parsed, err := parseCMake(path, filepath.ToSlash(relative))
		if err != nil {
			return nil, err
		}
		components = append(components, parsed...)
	}
	components, err = component.ResolveUnresolved(ctx, root, components, s.options.AIResolver, func(item component.Component) bool {
		switch item.UnresolvedReason {
		case "cmake_no_version", "vcpkg_baseline_only", "vcpkg_no_version", "conan_version_missing":
			return true
		default:
			return false
		}
	})
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return normalize(components), nil
}

func normalize(components []component.Component) []component.Component {
	unique := map[string]component.Component{}
	for _, item := range components {
		if item.Name == "" {
			continue
		}
		key := item.Ecosystem + "\x00" + strings.ToLower(item.Name) + "\x00" + item.Version + "\x00" + item.ManifestPath + "\x00" + item.ParentPURL
		if current, found := unique[key]; found {
			if current.GitCommit == "" {
				current.GitCommit = item.GitCommit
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
		return result[i].Ecosystem+result[i].Name+"@"+result[i].Version < result[j].Ecosystem+result[j].Name+"@"+result[j].Version
	})
	return result
}
