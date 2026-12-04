package parser

import (
	"regexp"
	"strings"
)

var exactVersionPattern = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+_-]*$`)

// exactVersion only accepts resolved versions, not a manifest's lower bound,
// caret/tilde constraint, wildcard, branch or dist-tag.
func exactVersion(specification string) (string, bool) {
	version := strings.TrimSpace(specification)
	return version, exactVersionPattern.MatchString(version)
}

func resolvedPURL(ecosystem, name, specification string) string {
	version, ok := exactVersion(specification)
	if !ok {
		return ""
	}
	return PURL(ecosystem, name, version)
}
