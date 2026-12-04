package matcher

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"scagent/backend/internal/model"
)

type SnykProvider struct {
	client *APIClient
	orgID  string
}

func NewSnykProvider(baseURL, orgID, token string, proxyURLs ...string) *SnykProvider {
	if baseURL == "" {
		baseURL = "https://api.snyk.io"
	}
	return &SnykProvider{client: NewAPIClient(baseURL, map[string]string{"Authorization": "token " + token, "Accept": "application/vnd.api+json"}, 20*time.Second, 5, proxyURLs...), orgID: orgID}
}
func (p *SnykProvider) Name() string { return "snyk" }

func (p *SnykProvider) MatchBatch(ctx context.Context, components []model.TaskComponent) (map[string][]MatchedVuln, error) {
	result := map[string][]MatchedVuln{}
	for _, component := range components {
		matches, err := p.QueryOne(ctx, component.PURL)
		if err != nil {
			return result, err
		}
		result[component.PURL] = append(result[component.PURL], matches...)
	}
	return result, nil
}

func (p *SnykProvider) QueryOne(ctx context.Context, purl string) ([]MatchedVuln, error) {
	path := "/rest/orgs/" + url.PathEscape(p.orgID) + "/packages/" + url.QueryEscape(purl) + "/issues"
	var response struct {
		Data []struct {
			ID         string                 `json:"id"`
			Attributes map[string]interface{} `json:"attributes"`
		} `json:"data"`
	}
	if err := p.client.doJSON(ctx, "GET", path, url.Values{"version": {"2024-06-26"}}, nil, &response); err != nil {
		return nil, err
	}
	result := make([]MatchedVuln, 0, len(response.Data))
	for _, item := range response.Data {
		attributes := item.Attributes
		vulnerability := MatchedVuln{VulnID: item.ID, Source: "snyk", Title: stringValue(attributes, "title"), Description: stringValue(attributes, "description"), Severity: NormalizeSeverity(stringValue(attributes, "effective_severity_level"))}
		if vulnerability.Title == "" {
			vulnerability.Title = stringValue(attributes, "key")
		}
		if vulnerability.VulnID == "" {
			vulnerability.VulnID = stringValue(attributes, "key")
		}
		if score, found := attributes["cvss_score"].(float64); found {
			vulnerability.CVSSScore = &score
		}
		vulnerability.CVSSVector = stringValue(attributes, "cvss_vector")
		if vulnerability.Severity == "UNKNOWN" {
			vulnerability.Severity = SeverityFromScore(vulnerability.CVSSScore)
		}
		for _, problem := range mapSlice(attributes["problems"]) {
			if id := stringValue(problem, "id"); id != "" {
				vulnerability.Aliases = append(vulnerability.Aliases, id)
			}
		}
		for _, reference := range mapSlice(attributes["references"]) {
			vulnerability.References = append(vulnerability.References, Reference{Type: "REFERENCE", URL: stringValue(reference, "url")})
		}
		for _, coordinate := range mapSlice(attributes["coordinates"]) {
			for _, remedy := range mapSlice(coordinate["remedies"]) {
				vulnerability.FixedVersion = firstNonempty(vulnerability.FixedVersion, stringValue(remedy, "version"), stringValue(remedy, "description"))
			}
			if remedy, found := coordinate["remedy"].(map[string]interface{}); found {
				vulnerability.FixedVersion = firstNonempty(vulnerability.FixedVersion, stringValue(remedy, "version"), stringValue(remedy, "description"))
			}
			vulnerability.AffectedRange = firstNonempty(stringValue(coordinate, "representation"), vulnerability.AffectedRange)
		}
		vulnerability.VulnID = CanonicalID(vulnerability)
		vulnerability.RawPayload = attributes
		result = append(result, vulnerability)
	}
	return result, nil
}

func stringValue(values map[string]interface{}, key string) string {
	value, _ := values[key].(string)
	return value
}
func mapSlice(value interface{}) []map[string]interface{} {
	items, _ := value.([]interface{})
	result := make([]map[string]interface{}, 0, len(items))
	for _, item := range items {
		if object, found := item.(map[string]interface{}); found {
			result = append(result, object)
		}
	}
	return result
}
func firstNonempty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func rawPayload(value interface{}) json.RawMessage {
	payload, _ := json.Marshal(value)
	return payload
}
