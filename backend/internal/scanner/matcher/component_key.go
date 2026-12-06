package matcher

import (
	"strings"

	"scagent/backend/internal/model"
)

// componentMatchKey keeps commit-only CMake dependencies addressable while
// preserving PURL keys for all existing providers and API responses.
func componentMatchKey(component model.TaskComponent) string {
	if component.PURL != "" {
		return component.PURL
	}
	if commit := strings.ToLower(strings.TrimSpace(component.GitCommit)); commit != "" {
		return "commit:" + commit
	}
	return ""
}
