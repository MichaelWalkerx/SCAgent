package component

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Component is the shared, persistence-ready representation used by the
// directory scanners. GitCommit is populated by CMake FetchContent when a
// dependency is pinned to an exact commit rather than a release version.
type Component struct {
	Ecosystem        string  `json:"ecosystem"`
	Name             string  `json:"name"`
	Version          string  `json:"version"`
	PURL             string  `json:"purl"`
	License          string  `json:"license"`
	LicenseRisk      string  `json:"license_risk"`
	HasInstallScript bool    `json:"has_install_script"`
	IsDirect         bool    `json:"is_direct"`
	ManifestPath     string  `json:"manifest_path"`
	ParentPURL       string  `json:"parent_purl"`
	DependencyDepth  int16   `json:"dependency_depth"`
	Scope            string  `json:"scope"`
	ResolutionSource string  `json:"resolution_source"`
	Confidence       float64 `json:"confidence"`
	UnresolvedReason string  `json:"unresolved_reason"`
	GitCommit        string  `json:"git_commit"`
}

type UnresolvedDependency struct {
	Ecosystem        string `json:"ecosystem"`
	Name             string `json:"name"`
	RequestedVersion string `json:"requested_version"`
	ManifestPath     string `json:"manifest_path"`
	UnresolvedReason string `json:"unresolved_reason"`
	Context          string `json:"context"`
}

type AIResolveRequest struct {
	Items []UnresolvedDependency `json:"unresolved_items"`
}

type AIResolvedDependency struct {
	Ecosystem       string  `json:"ecosystem"`
	Name            string  `json:"name"`
	ManifestPath    string  `json:"manifest_path"`
	InferredVersion string  `json:"inferred_version"`
	Confidence      float64 `json:"confidence"`
	Evidence        string  `json:"evidence"`
}

type AIResolver interface {
	ResolveDependencyVersions(context.Context, AIResolveRequest) ([]AIResolvedDependency, error)
}

type ScanOptions struct {
	EnableDepsDev  bool
	DepsDevBaseURL string
	DepsDevConc    int
	HTTPClient     *http.Client
	AIResolver     AIResolver
}

func DefaultScanOptions() ScanOptions {
	return ScanOptions{EnableDepsDev: true, DepsDevBaseURL: "https://api.deps.dev/v3", DepsDevConc: 8}
}

func NormalizeScanOptions(options ScanOptions) ScanOptions {
	if options.DepsDevBaseURL == "" {
		options.DepsDevBaseURL = "https://api.deps.dev/v3"
	}
	if options.DepsDevConc <= 0 {
		options.DepsDevConc = 8
	}
	if options.DepsDevConc > 64 {
		options.DepsDevConc = 64
	}
	if options.HTTPClient == nil {
		options.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return options
}

var exactVersionPattern = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+_-]*$`)

func ExactVersion(specification string) (string, bool) {
	version := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(specification), "="))
	return version, exactVersionPattern.MatchString(version)
}

func ResolvedPURL(ecosystem, name, specification string) string {
	version, ok := ExactVersion(specification)
	if !ok || strings.TrimSpace(name) == "" {
		return ""
	}
	return PURL(ecosystem, name, version)
}

func PURL(ecosystem, name, version string) string {
	if name == "" || version == "" {
		return ""
	}
	typ := map[string]string{"java": "maven", "python": "pypi", "php": "composer", "go": "golang", "rust": "cargo", "cpp": "generic"}[ecosystem]
	if typ == "" {
		typ = ecosystem
	}
	var namespace, packageName string
	switch typ {
	case "maven", "composer":
		parts := strings.SplitN(name, ":", 2)
		if typ == "composer" {
			parts = strings.SplitN(name, "/", 2)
		}
		if len(parts) != 2 {
			return ""
		}
		namespace, packageName = parts[0], parts[1]
	case "npm":
		if strings.HasPrefix(name, "@") {
			parts := strings.SplitN(strings.TrimPrefix(name, "@"), "/", 2)
			if len(parts) != 2 {
				return ""
			}
			namespace, packageName = "@"+parts[0], parts[1]
		} else {
			packageName = name
		}
	default:
		index := strings.LastIndex(name, "/")
		if index >= 0 {
			namespace, packageName = name[:index], name[index+1:]
		} else {
			packageName = name
		}
	}
	result := "pkg:" + typ + "/"
	if namespace != "" {
		result += strings.Join(escapeSegments(namespace), "/") + "/"
	}
	return result + escape(packageName) + "@" + escape(version)
}

func escapeSegments(value string) []string {
	parts := strings.Split(value, "/")
	for index := range parts {
		parts[index] = escape(parts[index])
	}
	return parts
}

func escape(value string) string {
	return strings.ReplaceAll(url.PathEscape(value), "@", "%40")
}
