package cpp

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"scagent/backend/internal/scanner/parser/component"
)

var (
	cmakeSet      = regexp.MustCompile(`(?is)\bset\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s+([^\)]+)\)`)
	cmakeFetch    = regexp.MustCompile(`(?is)\bFetchContent_Declare\s*\(([^\)]*)\)`)
	cmakeExternal = regexp.MustCompile(`(?is)\bExternalProject_Add\s*\(([^\)]*)\)`)
	cmakeFind     = regexp.MustCompile(`(?is)\bfind_package\s*\(([^\)]*)\)`)
	commitSHA     = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	versionInURL  = regexp.MustCompile(`(?i)-v?([0-9]+(?:\.[0-9]+)+(?:[-+][0-9a-z.-]+)?)\.(?:tar\.gz|tar\.xz|tar|tgz|zip|gz)`)
)

func parseCMake(path, manifestPath string) ([]component.Component, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	content := stripCMakeComments(string(data))
	variables := map[string]string{}
	for _, match := range cmakeSet.FindAllStringSubmatch(content, -1) {
		variables[match[1]] = strings.Trim(strings.TrimSpace(match[2]), "\"'")
	}
	content = replaceCMakeVariables(content, variables)
	components := []component.Component{}
	for _, match := range cmakeFetch.FindAllStringSubmatch(content, -1) {
		tokens := cmakeTokens(match[1])
		if len(tokens) == 0 {
			continue
		}
		tag := cmakeArgument(tokens, "GIT_TAG")
		version, commit := "", ""
		if commitSHA.MatchString(tag) {
			commit = strings.ToLower(tag)
		} else {
			version = strings.TrimPrefix(tag, "v")
		}
		components = append(components, cmakeComponent(tokens[0], version, commit, manifestPath))
	}
	for _, match := range cmakeExternal.FindAllStringSubmatch(content, -1) {
		tokens := cmakeTokens(match[1])
		if len(tokens) == 0 {
			continue
		}
		archiveURL := cmakeArgument(tokens, "URL")
		version := ""
		if found := versionInURL.FindStringSubmatch(filepath.Base(archiveURL)); len(found) == 2 {
			version = found[1]
		}
		components = append(components, cmakeComponent(tokens[0], version, "", manifestPath))
	}
	for _, match := range cmakeFind.FindAllStringSubmatch(content, -1) {
		tokens := cmakeTokens(match[1])
		if len(tokens) == 0 {
			continue
		}
		version := ""
		if len(tokens) > 1 {
			candidate := strings.TrimPrefix(tokens[1], "v")
			if _, ok := component.ExactVersion(candidate); ok {
				version = candidate
			}
		}
		components = append(components, cmakeComponent(tokens[0], version, "", manifestPath))
	}
	return components, nil
}

func cmakeComponent(name, version, commit, manifestPath string) component.Component {
	item := component.Component{Ecosystem: "generic", Name: name, Version: version, IsDirect: true, ManifestPath: manifestPath, DependencyDepth: 1, Scope: "prod", ResolutionSource: "CMAKE_STATIC", Confidence: 1, GitCommit: commit}
	item.PURL = component.ResolvedPURL("generic", name, version)
	if version == "" {
		item.UnresolvedReason = "cmake_no_version"
	}
	return item
}

func stripCMakeComments(content string) string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for index, line := range lines {
		quoted := false
		for position, character := range line {
			if character == '"' {
				quoted = !quoted
			}
			if character == '#' && !quoted {
				lines[index] = line[:position]
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}

func replaceCMakeVariables(content string, variables map[string]string) string {
	for pass := 0; pass < 10; pass++ {
		changed := false
		for name, value := range variables {
			variable := "${" + name + "}"
			if strings.Contains(content, variable) {
				content = strings.ReplaceAll(content, variable, value)
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return content
}

func cmakeTokens(content string) []string {
	fields := strings.Fields(content)
	result := make([]string, 0, len(fields))
	for _, field := range fields {
		result = append(result, strings.Trim(field, "\"'"))
	}
	return result
}

func cmakeArgument(tokens []string, name string) string {
	for index, token := range tokens {
		if strings.EqualFold(token, name) && index+1 < len(tokens) {
			return tokens[index+1]
		}
	}
	return ""
}
