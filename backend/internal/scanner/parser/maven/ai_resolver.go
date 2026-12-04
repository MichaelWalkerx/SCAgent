package maven

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func applyAIResolution(ctx context.Context, root string, dependencies []directDependency, options ScanOptions) ([]directDependency, []string) {
	warnings := []string{}
	if !options.EnableAIResolve || options.AIResolver == nil {
		return dependencies, warnings
	}
	byManifest := map[string][]int{}
	manifestOrder := []string{}
	for index, dependency := range dependencies {
		version := strings.TrimSpace(dependency.component.Version)
		if version != "" && !strings.Contains(version, "${") {
			continue
		}
		manifest := dependency.component.ManifestPath
		if _, exists := byManifest[manifest]; !exists {
			manifestOrder = append(manifestOrder, manifest)
		}
		byManifest[manifest] = append(byManifest[manifest], index)
	}
	buildContext := collectBuildContext(root)
	for _, manifest := range manifestOrder {
		if ctx.Err() != nil {
			break
		}
		indexes := byManifest[manifest]
		request := AIResolveRequest{Items: make([]AIResolveItem, 0, len(indexes))}
		lookup := map[string]int{}
		for _, index := range indexes {
			component := dependencies[index].component
			request.Items = append(request.Items, AIResolveItem{
				GroupID: component.GroupID, ArtifactID: component.ArtifactID,
				RequestedVersion: component.Version, ManifestPath: manifest,
				POMSnippet:   readPOMSnippet(root, manifest, component.ArtifactID),
				BuildContext: buildContext, ImportSamples: collectJavaImports(ctx, root, component.GroupID, 3),
			})
			lookup[component.GroupID+":"+component.ArtifactID] = index
		}
		resolved, err := options.AIResolver.ResolveMavenCoordinates(ctx, request)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s 的 AI 残缺坐标补全失败：%v", manifest, err))
			continue
		}
		for _, candidate := range resolved {
			key := strings.TrimSpace(candidate.GroupID) + ":" + strings.TrimSpace(candidate.ArtifactID)
			index, found := lookup[key]
			if !found {
				warnings = append(warnings, "AI 返回了未请求补全的坐标，已拒绝："+key)
				continue
			}
			component := &dependencies[index].component
			if candidate.Confidence < 0 || candidate.Confidence > 1 {
				component.UnresolvedReason = "AI 返回了越界置信度，未采纳推测版本"
				continue
			}
			if candidate.Confidence < 0.5 {
				component.Version = ""
				component.PURL = ""
				component.UnresolvedReason = fmt.Sprintf("AI 推测置信度 %.2f 低于 0.50，仅保留版本未知告警", candidate.Confidence)
				continue
			}
			version := strings.TrimSpace(candidate.InferredVersion)
			inferredPURL := packageURL(component.GroupID, component.ArtifactID, version)
			if !mavenCoordinatePart.MatchString(version) || strings.Contains(version, "..") || inferredPURL == "" {
				component.UnresolvedReason = "AI 推测版本不是合法的精确版本，未采纳"
				continue
			}
			component.Version = version
			component.PURL = inferredPURL
			component.ResolutionSource = SourceAIInferred
			component.Confidence = candidate.Confidence
			component.UnresolvedReason = ""
		}
	}
	return dependencies, warnings
}

func readPOMSnippet(root, manifest, artifact string) string {
	path, ok := secureWorkspacePath(root, filepath.Join(root, filepath.FromSlash(manifest)))
	if !ok {
		return ""
	}
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() > 4<<20 {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.ContainsRune(data, '\x00') {
		return ""
	}
	content := string(data)
	parts := make([]string, 0, 3)
	for _, tag := range []string{"parent", "properties"} {
		pattern := regexp.MustCompile(`(?s)<` + tag + `(?:\s[^>]*)?>.*?</` + tag + `>`)
		if match := pattern.FindString(content); match != "" {
			parts = append(parts, match)
		}
	}
	if location := strings.Index(content, "<artifactId>"+artifact+"</artifactId>"); location >= 0 {
		start, end := location-800, location+1200
		if start < 0 {
			start = 0
		}
		if end > len(content) {
			end = len(content)
		}
		parts = append(parts, content[start:end])
	}
	result := strings.Join(parts, "\n")
	if result == "" {
		result = content
	}
	if len(result) > 3000 {
		result = result[:3000]
	}
	return result
}

func collectBuildContext(root string) string {
	lines := []string{}
	for _, name := range []string{"Dockerfile", ".gitlab-ci.yml", "Jenkinsfile", "pom.xml"} {
		path, ok := secureWorkspacePath(root, filepath.Join(root, name))
		if !ok {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() && len(lines) < 80 {
			line := strings.TrimSpace(scanner.Text())
			lower := strings.ToLower(line)
			if strings.Contains(lower, "-dversion") || strings.Contains(lower, "from maven:") || strings.Contains(lower, "spring-boot") || strings.Contains(lower, "java.version") || strings.Contains(lower, "maven.compiler") {
				lines = append(lines, name+": "+line)
			}
		}
		_ = file.Close()
	}
	result := strings.Join(lines, "\n")
	if len(result) > 4000 {
		result = result[:4000]
	}
	return result
}

func collectJavaImports(ctx context.Context, root, group string, limit int) []string {
	result := []string{}
	if group == "" || strings.Contains(group, "${") {
		return result
	}
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil || len(result) >= limit {
			return filepath.SkipAll
		}
		if entry.IsDir() {
			if path != root && mavenSkippedDirectories[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".java" || !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Size() > 1<<20 {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(data, []byte(group)) {
			return nil
		}
		for lineNumber, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "import ") && strings.Contains(trimmed, group) {
				relative, _ := filepath.Rel(root, path)
				result = append(result, fmt.Sprintf("%s:%d: %s", filepath.ToSlash(relative), lineNumber+1, trimmed))
				if len(result) >= limit {
					break
				}
			}
		}
		return nil
	})
	return result
}
