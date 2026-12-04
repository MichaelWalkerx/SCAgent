package maven

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var mavenPropertyPattern = regexp.MustCompile(`\$\{([^}]+)\}`)
var mavenCoordinatePart = regexp.MustCompile(`^[A-Za-z0-9_.+\-]+$`)

type bomCacheEntry struct {
	data      []byte
	expiresAt time.Time
}

var remoteBOMCache sync.Map

type staticPOMResolver struct {
	root     string
	all      []discoveredPOM
	options  ScanOptions
	client   *http.Client
	warnings []string
}

func (r *staticPOMResolver) resolve(ctx context.Context) ([]directDependency, []string) {
	result := make([]directDependency, 0)
	for _, current := range r.all {
		if err := ctx.Err(); err != nil {
			r.warnings = append(r.warnings, "静态 POM 解析已取消")
			break
		}
		dependencies, err := r.resolveProject(ctx, current)
		if err != nil {
			r.warnings = append(r.warnings, fmt.Sprintf("%s：%v", current.manifestPath, err))
			continue
		}
		result = append(result, dependencies...)
	}
	return result, r.warnings
}

func (r *staticPOMResolver) resolveProject(ctx context.Context, current discoveredPOM) ([]directDependency, error) {
	chain := parentChain(current, r.all, r.root)
	properties := map[string]string{}
	for _, item := range chain {
		for key, value := range item.project.Properties.Values {
			properties[strings.TrimSpace(key)] = value
		}
		for _, profile := range item.project.Profiles {
			if profile.Activation.ActiveByDefault {
				for key, value := range profile.Properties.Values {
					properties[strings.TrimSpace(key)] = value
				}
			}
		}
	}
	group := effectiveRawGroup(current.project)
	artifact := strings.TrimSpace(current.project.ArtifactID)
	version := effectiveRawVersion(current.project)
	properties["project.groupId"] = group
	properties["project.artifactId"] = artifact
	properties["project.version"] = version
	properties["pom.groupId"] = group
	properties["pom.artifactId"] = artifact
	properties["pom.version"] = version
	properties["project.parent.groupId"] = strings.TrimSpace(current.project.Parent.GroupID)
	properties["project.parent.version"] = strings.TrimSpace(current.project.Parent.Version)
	group = resolveProp(group, properties, 10)
	artifact = resolveProp(artifact, properties, 10)
	version = resolveProp(version, properties, 10)
	properties["project.groupId"] = group
	properties["project.artifactId"] = artifact
	properties["project.version"] = version
	properties["pom.groupId"] = group
	properties["pom.artifactId"] = artifact
	properties["pom.version"] = version

	managed := map[string]string{}
	remoteVisited := map[string]bool{}
	for _, item := range chain {
		local, err := r.dependencyManagement(ctx, item.project, properties, remoteVisited, 0)
		if err != nil {
			r.warnings = append(r.warnings, fmt.Sprintf("%s 的 BOM 解析部分降级：%v", item.manifestPath, err))
		}
		for key, value := range local {
			managed[key] = value
		}
	}

	type dependencyKey struct{ group, artifact, typ, classifier string }
	merged := map[dependencyKey]mavenDependency{}
	order := make([]dependencyKey, 0)
	for _, item := range chain {
		declarations := append([]mavenDependency{}, item.project.Dependencies...)
		for _, profile := range item.project.Profiles {
			if profile.Activation.ActiveByDefault {
				declarations = append(declarations, profile.Dependencies...)
			}
		}
		for _, dependency := range declarations {
			key := dependencyKey{
				group:      resolveProp(dependency.GroupID, properties, 10),
				artifact:   resolveProp(dependency.ArtifactID, properties, 10),
				typ:        resolveProp(dependency.Type, properties, 10),
				classifier: resolveProp(dependency.Classifier, properties, 10),
			}
			if _, exists := merged[key]; !exists {
				order = append(order, key)
			}
			merged[key] = dependency
		}
	}
	components := make([]directDependency, 0, len(order))
	for _, key := range order {
		dependency := merged[key]
		scope := strings.ToLower(strings.TrimSpace(resolveProp(dependency.Scope, properties, 10)))
		if scope == "" {
			scope = "compile"
		}
		if scope == "test" && !r.options.IncludeTestScope || scope == "import" || strings.EqualFold(strings.TrimSpace(dependency.Optional), "true") {
			continue
		}
		dependencyVersion := resolveProp(dependency.Version, properties, 10)
		if dependencyVersion == "" {
			dependencyVersion = resolveProp(managed[key.group+":"+key.artifact], properties, 10)
		}
		reason := ""
		if dependencyVersion == "" {
			reason = "版本未声明，本地父 POM、dependencyManagement 与可用 BOM 均未提供版本"
		} else if strings.Contains(dependencyVersion, "${") {
			reason = "版本属性无法确定：" + dependencyVersion
		}
		exclusions := make([]mavenExclusion, 0, len(dependency.Exclusions))
		for _, exclusion := range dependency.Exclusions {
			exclusions = append(exclusions, mavenExclusion{GroupID: resolveProp(exclusion.GroupID, properties, 10), ArtifactID: resolveProp(exclusion.ArtifactID, properties, 10)})
		}
		components = append(components, directDependency{
			component: ResolvedComponent{
				GroupID: key.group, ArtifactID: key.artifact, Version: dependencyVersion, Scope: scope,
				PURL: packageURL(key.group, key.artifact, dependencyVersion), ManifestPath: current.manifestPath,
				Depth: 1, IsDirect: true, ResolutionSource: SourceStaticPOM, Confidence: 1, UnresolvedReason: reason,
			},
			exclusions: exclusions,
		})
	}
	return components, nil
}

func (r *staticPOMResolver) dependencyManagement(ctx context.Context, project mavenProject, properties map[string]string, visited map[string]bool, depth int) (map[string]string, error) {
	entries := append([]mavenDependency{}, project.DependencyManagement.Dependencies...)
	for _, profile := range project.Profiles {
		if profile.Activation.ActiveByDefault {
			entries = append(entries, profile.DependencyManagement.Dependencies...)
		}
	}
	managed := map[string]string{}
	var warnings []string
	for _, dependency := range entries {
		group := resolveProp(dependency.GroupID, properties, 10)
		artifact := resolveProp(dependency.ArtifactID, properties, 10)
		version := resolveProp(dependency.Version, properties, 10)
		if strings.TrimSpace(dependency.Type) != "pom" || !strings.EqualFold(strings.TrimSpace(dependency.Scope), "import") {
			continue
		}
		if !r.options.EnableDepsDev || group == "" || artifact == "" || version == "" || strings.Contains(version, "${") {
			continue
		}
		imported, err := r.fetchBOMManagement(ctx, group, artifact, version, visited, depth+1)
		if err != nil {
			warnings = append(warnings, err.Error())
			continue
		}
		for key, value := range imported {
			if _, exists := managed[key]; !exists {
				managed[key] = value
			}
		}
	}
	for _, dependency := range entries {
		if strings.TrimSpace(dependency.Type) == "pom" && strings.EqualFold(strings.TrimSpace(dependency.Scope), "import") {
			continue
		}
		group := resolveProp(dependency.GroupID, properties, 10)
		artifact := resolveProp(dependency.ArtifactID, properties, 10)
		version := resolveProp(dependency.Version, properties, 10)
		if group != "" && artifact != "" && version != "" && !strings.Contains(version, "${") {
			managed[group+":"+artifact] = version
		}
	}
	if len(warnings) > 0 {
		return managed, fmt.Errorf("%s", strings.Join(warnings, "; "))
	}
	return managed, nil
}

func (r *staticPOMResolver) fetchBOMManagement(ctx context.Context, group, artifact, version string, visited map[string]bool, depth int) (map[string]string, error) {
	key := group + ":" + artifact + ":" + version
	if depth > 8 || visited[key] {
		return nil, nil
	}
	visited[key] = true
	defer delete(visited, key)
	data, err := r.fetchBOM(ctx, group, artifact, version)
	if err != nil {
		return nil, err
	}
	project, err := decodePOM(data)
	if err != nil {
		return nil, fmt.Errorf("BOM %s XML 无效：%w", key, err)
	}
	properties := map[string]string{}
	for name, value := range project.Properties.Values {
		properties[name] = value
	}
	groupValue := effectiveRawGroup(project)
	versionValue := effectiveRawVersion(project)
	properties["project.groupId"] = groupValue
	properties["project.artifactId"] = project.ArtifactID
	properties["project.version"] = versionValue
	properties["pom.groupId"] = groupValue
	properties["pom.version"] = versionValue
	properties["project.parent.groupId"] = project.Parent.GroupID
	properties["project.parent.version"] = project.Parent.Version
	return r.dependencyManagement(ctx, project, properties, visited, depth)
}

func (r *staticPOMResolver) fetchBOM(ctx context.Context, group, artifact, version string) ([]byte, error) {
	if !mavenCoordinatePart.MatchString(group) || !mavenCoordinatePart.MatchString(artifact) || !mavenCoordinatePart.MatchString(version) || strings.Contains(group, "..") {
		return nil, fmt.Errorf("BOM 坐标不合法：%s:%s:%s", group, artifact, version)
	}
	cacheKey := r.options.MavenCentralBaseURL + "\x00" + group + ":" + artifact + ":" + version
	if cached, found := remoteBOMCache.Load(cacheKey); found && time.Now().Before(cached.(bomCacheEntry).expiresAt) {
		return append([]byte(nil), cached.(bomCacheEntry).data...), nil
	}
	requestURL := strings.TrimRight(r.options.MavenCentralBaseURL, "/") + "/" + strings.ReplaceAll(group, ".", "/") + "/" + url.PathEscape(artifact) + "/" + url.PathEscape(version) + "/" + url.PathEscape(artifact) + "-" + url.PathEscape(version) + ".pom"
	requestContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, requestURL, nil)
	if err != nil {
		return nil, err
	}
	response, err := r.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("获取 BOM %s:%s:%s 失败", group, artifact, version)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return nil, fmt.Errorf("获取 BOM %s:%s:%s 返回 HTTP %d", group, artifact, version, response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 4<<20+1))
	if err != nil || len(data) > 4<<20 {
		return nil, fmt.Errorf("BOM %s:%s:%s 内容无效或超过 4 MiB", group, artifact, version)
	}
	remoteBOMCache.Store(cacheKey, bomCacheEntry{data: append([]byte(nil), data...), expiresAt: time.Now().Add(24 * time.Hour)})
	return data, nil
}

func resolveProp(value string, properties map[string]string, maxDepth int) string {
	value = strings.TrimSpace(value)
	seen := map[string]bool{}
	for depth := 0; depth < maxDepth && strings.Contains(value, "${"); depth++ {
		if seen[value] {
			break
		}
		seen[value] = true
		replaced := mavenPropertyPattern.ReplaceAllStringFunc(value, func(match string) string {
			key := strings.TrimSuffix(strings.TrimPrefix(match, "${"), "}")
			if replacement, found := properties[key]; found {
				return replacement
			}
			return match
		})
		if replaced == value {
			break
		}
		value = strings.TrimSpace(replaced)
	}
	return value
}
