package component

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ResolveUnresolved applies AI inference only to entries explicitly declared
// eligible by an ecosystem scanner. Existing exact versions are never sent.
func ResolveUnresolved(ctx context.Context, root string, components []Component, resolver AIResolver, eligible func(Component) bool) ([]Component, error) {
	if resolver == nil {
		return components, nil
	}
	request := AIResolveRequest{Items: make([]UnresolvedDependency, 0)}
	for _, item := range components {
		if item.PURL != "" || !eligible(item) {
			continue
		}
		if len(request.Items) >= 50 {
			break
		}
		request.Items = append(request.Items, UnresolvedDependency{
			Ecosystem: item.Ecosystem, Name: item.Name, RequestedVersion: item.Version,
			ManifestPath: item.ManifestPath, UnresolvedReason: item.UnresolvedReason,
			Context: resolutionContext(root, item.ManifestPath),
		})
	}
	if len(request.Items) == 0 {
		return components, nil
	}
	resolved, err := resolver.ResolveDependencyVersions(ctx, request)
	if err != nil {
		return components, err
	}
	for _, candidate := range resolved {
		version, ok := ExactVersion(candidate.InferredVersion)
		if !ok || candidate.Confidence <= 0 || candidate.Confidence > 1 {
			continue
		}
		for index := range components {
			item := &components[index]
			if item.PURL != "" || !eligible(*item) || !strings.EqualFold(item.Name, candidate.Name) || item.Ecosystem != candidate.Ecosystem {
				continue
			}
			if candidate.ManifestPath != item.ManifestPath {
				continue
			}
			item.Version = version
			item.PURL = PURL(item.Ecosystem, item.Name, version)
			item.ResolutionSource = "AI_INFERRED"
			item.Confidence = candidate.Confidence
			item.UnresolvedReason = ""
		}
	}
	return components, nil
}

func resolutionContext(root, manifestPath string) string {
	parts := make([]string, 0, 3)
	if content := readWorkspaceFile(root, filepath.FromSlash(manifestPath), 32<<10); content != "" {
		parts = append(parts, "MANIFEST "+manifestPath+"\n"+content)
	}
	for _, name := range []string{"README.md", "Dockerfile"} {
		if content := readWorkspaceFile(root, name, 32<<10); content != "" {
			parts = append(parts, name+"\n"+content)
		}
	}
	thirdParty := filepath.Join(root, "third_party")
	headers := 0
	_ = filepath.Walk(thirdParty, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() || headers >= 8 {
			return nil
		}
		extension := strings.ToLower(filepath.Ext(path))
		if !map[string]bool{".h": true, ".hpp": true}[extension] {
			return nil
		}
		relative, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		if content := readWorkspaceFile(root, relative, 8<<10); content != "" {
			parts = append(parts, filepath.ToSlash(relative)+"\n"+content)
			headers++
		}
		return nil
	})
	return strings.Join(parts, "\n\n")
}

func readWorkspaceFile(root, name string, limit int64) string {
	if name == "" || filepath.IsAbs(name) {
		return ""
	}
	target := filepath.Join(root, name)
	relative, err := filepath.Rel(root, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return ""
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return ""
	}
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return ""
	}
	resolvedRelative, err := filepath.Rel(resolvedRoot, resolvedTarget)
	if err != nil || resolvedRelative == ".." || strings.HasPrefix(resolvedRelative, ".."+string(os.PathSeparator)) {
		return ""
	}
	info, err := os.Stat(resolvedTarget)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	file, err := os.Open(resolvedTarget)
	if err != nil {
		return ""
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil {
		return ""
	}
	return string(data)
}
