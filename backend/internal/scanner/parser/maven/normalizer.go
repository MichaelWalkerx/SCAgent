package maven

import (
	"net/url"
	"sort"
	"strings"
)

func packageURL(groupID, artifactID, version string) string {
	groupID = strings.TrimSpace(groupID)
	artifactID = strings.TrimSpace(artifactID)
	version = strings.TrimSpace(version)
	if groupID == "" || artifactID == "" || version == "" || strings.Contains(version, "${") || version[0] < '0' || version[0] > '9' {
		return ""
	}
	return "pkg:maven/" + escapePURL(groupID) + "/" + escapePURL(artifactID) + "@" + escapePURL(version)
}

func escapePURL(value string) string {
	return strings.ReplaceAll(url.PathEscape(value), "@", "%40")
}

func normalizeComponents(components []ResolvedComponent, internal map[string]struct{}) []ResolvedComponent {
	type selected struct {
		component ResolvedComponent
		priority  int
	}
	unique := map[string]selected{}
	for _, component := range components {
		component.GroupID = strings.TrimSpace(component.GroupID)
		component.ArtifactID = strings.TrimSpace(component.ArtifactID)
		component.Version = strings.TrimSpace(component.Version)
		component.Scope = strings.ToLower(strings.TrimSpace(component.Scope))
		if component.Scope == "" {
			component.Scope = "compile"
		}
		if component.GroupID == "" || component.ArtifactID == "" {
			continue
		}
		if _, found := internal[component.GroupID+":"+component.ArtifactID]; found {
			continue
		}
		if component.PURL == "" {
			component.PURL = packageURL(component.GroupID, component.ArtifactID, component.Version)
		}
		if component.Depth < 1 {
			component.Depth = 1
		}
		if component.IsDirect {
			component.Depth = 1
			component.ParentPURL = ""
		}
		if component.ResolutionSource == "" {
			component.ResolutionSource = SourceStaticPOM
		}
		if component.Confidence == 0 && component.ResolutionSource != SourceAIInferred {
			component.Confidence = 1
		}
		identity := component.ManifestPath + "\x00" + component.PURL
		if component.PURL == "" {
			identity = component.ManifestPath + "\x00" + component.GroupID + ":" + component.ArtifactID
		}
		priority := sourcePriority(component.ResolutionSource)
		existing, found := unique[identity]
		if !found || component.IsDirect && !existing.component.IsDirect ||
			component.IsDirect == existing.component.IsDirect && priority > existing.priority {
			unique[identity] = selected{component: component, priority: priority}
		}
	}
	result := make([]ResolvedComponent, 0, len(unique))
	for _, item := range unique {
		result = append(result, item.component)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ManifestPath != result[j].ManifestPath {
			return result[i].ManifestPath < result[j].ManifestPath
		}
		if result[i].PURL != result[j].PURL {
			return result[i].PURL < result[j].PURL
		}
		return result[i].GroupID+":"+result[i].ArtifactID < result[j].GroupID+":"+result[j].ArtifactID
	})
	return result
}

func sourcePriority(source ResolutionSource) int {
	switch source {
	case SourceMvnTree:
		return 4
	case SourceStaticPOM:
		return 3
	case SourceDepsDev:
		return 2
	case SourceAIInferred:
		return 1
	default:
		return 0
	}
}

func excludedBy(gav string, exclusions []mavenExclusion) bool {
	for _, exclusion := range exclusions {
		group := strings.TrimSpace(exclusion.GroupID)
		artifact := strings.TrimSpace(exclusion.ArtifactID)
		parts := strings.SplitN(gav, ":", 2)
		if len(parts) == 2 && (group == "*" || group == parts[0]) && (artifact == "*" || artifact == parts[1]) {
			return true
		}
	}
	return false
}
