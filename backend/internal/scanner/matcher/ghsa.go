package matcher

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"scagent/backend/internal/model"
)

type GHSAProvider struct{ client *APIClient }

func NewGHSAProvider(baseURL, token string, proxyURLs ...string) *GHSAProvider {
	if baseURL == "" {
		baseURL = "https://api.github.com"
	}
	headers := map[string]string{"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
	if token != "" {
		headers["Authorization"] = "Bearer " + token
	}
	return &GHSAProvider{client: NewAPIClient(baseURL, headers, 15*time.Second, 5, proxyURLs...)}
}
func (p *GHSAProvider) Name() string { return "ghsa" }

func (p *GHSAProvider) MatchBatch(ctx context.Context, components []model.TaskComponent) (map[string][]MatchedVuln, error) {
	result := map[string][]MatchedVuln{}
	type advisoryResult struct {
		kind       string
		advisories []ghsaAdvisory
		err        error
	}
	for _, component := range components {
		ecosystem := map[string]string{"maven": "maven", "pypi": "pip", "composer": "composer", "golang": "go", "npm": "npm", "cargo": "rust", "nuget": "nuget"}[component.Ecosystem]
		if ecosystem == "" {
			continue
		}
		responses := make(chan advisoryResult, 2)
		for _, advisoryType := range []string{"reviewed", "malware"} {
			advisoryType := advisoryType
			go func() {
				query := url.Values{"ecosystem": {ecosystem}, "affects": {component.Name + "@" + component.Version}, "type": {advisoryType}, "per_page": {"100"}}
				var advisories []ghsaAdvisory
				err := p.client.doJSON(ctx, "GET", "/advisories", query, nil, &advisories)
				responses <- advisoryResult{kind: advisoryType, advisories: advisories, err: err}
			}()
		}
		for range 2 {
			response := <-responses
			if response.err != nil {
				return result, response.err
			}
			for _, advisory := range response.advisories {
				matched := convertGHSA(advisory)
				if response.kind == "malware" {
					matched.IsMalware = true
					matched.Severity = "CRITICAL"
					matched.Title = "供应链投毒：" + matched.Title
				}
				result[component.PURL] = appendGHSAAdvisory(result[component.PURL], matched)
			}
		}
	}
	return result, nil
}

func appendGHSAAdvisory(items []MatchedVuln, matched MatchedVuln) []MatchedVuln {
	canonical := CanonicalID(matched)
	for index, existing := range items {
		if CanonicalID(existing) != canonical {
			continue
		}
		if existing.IsMalware && !matched.IsMalware {
			items[index] = matched
		}
		return items
	}
	return append(items, matched)
}

type ghsaReference string

func (r *ghsaReference) UnmarshalJSON(data []byte) error {
	var plain string
	if err := json.Unmarshal(data, &plain); err == nil {
		*r = ghsaReference(plain)
		return nil
	}
	var object struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(data, &object); err != nil {
		return err
	}
	*r = ghsaReference(object.URL)
	return nil
}

type ghsaPatchedVersion string

func (v *ghsaPatchedVersion) UnmarshalJSON(data []byte) error {
	var plain string
	if err := json.Unmarshal(data, &plain); err == nil {
		*v = ghsaPatchedVersion(plain)
		return nil
	}
	var object struct {
		Identifier string `json:"identifier"`
	}
	if err := json.Unmarshal(data, &object); err != nil {
		return err
	}
	*v = ghsaPatchedVersion(object.Identifier)
	return nil
}

type ghsaAdvisory struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	CVSS        struct {
		Score        *float64 `json:"score"`
		VectorString string   `json:"vector_string"`
	} `json:"cvss"`
	CWEs []struct {
		CWEID string `json:"cwe_id"`
	} `json:"cwes"`
	References      []ghsaReference `json:"references"`
	PublishedAt     time.Time       `json:"published_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		VulnerableVersionRange string             `json:"vulnerable_version_range"`
		FirstPatchedVersion    ghsaPatchedVersion `json:"first_patched_version"`
	} `json:"vulnerabilities"`
}

func convertGHSA(advisory ghsaAdvisory) MatchedVuln {
	aliases := []string{advisory.GHSAID}
	if advisory.CVEID != "" {
		aliases = append(aliases, advisory.CVEID)
	}
	result := MatchedVuln{VulnID: advisory.GHSAID, Aliases: aliases, Source: "ghsa", Title: advisory.Summary, Description: advisory.Description, Severity: NormalizeSeverity(advisory.Severity), CVSSScore: advisory.CVSS.Score, CVSSVector: advisory.CVSS.VectorString, PublishedAt: &advisory.PublishedAt, ModifiedAt: &advisory.UpdatedAt}
	for _, cwe := range advisory.CWEs {
		result.CWEIDs = append(result.CWEIDs, cwe.CWEID)
	}
	for _, reference := range advisory.References {
		if reference != "" {
			result.References = append(result.References, Reference{Type: "ADVISORY", URL: string(reference)})
		}
	}
	for _, affected := range advisory.Vulnerabilities {
		result.AffectedRange = joinDifferent(result.AffectedRange, affected.VulnerableVersionRange)
		fixed := string(affected.FirstPatchedVersion)
		if fixed != "" && (result.FixedVersion == "" || compareVersions(fixed, result.FixedVersion) < 0) {
			result.FixedVersion = fixed
		}
	}
	if result.Severity == "UNKNOWN" {
		result.Severity = SeverityFromScore(result.CVSSScore)
	}
	result.VulnID = CanonicalID(result)
	return result
}

func (p *GHSAProvider) QueryOne(ctx context.Context, ecosystem, name, version string) ([]MatchedVuln, error) {
	matches, err := p.MatchBatch(ctx, []model.TaskComponent{{Ecosystem: ecosystem, Name: name, Version: version, PURL: "lookup"}})
	return matches["lookup"], err
}

func (p *GHSAProvider) Supports(ecosystem string) bool {
	return strings.Contains(",maven,pypi,composer,golang,npm,cargo,nuget,", ","+ecosystem+",")
}
