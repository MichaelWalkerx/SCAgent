package matcher

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	"scagent/backend/internal/model"
)

type OSVProvider struct{ client *APIClient }

func NewOSVProvider(baseURL string, proxyURLs ...string) *OSVProvider {
	if baseURL == "" {
		baseURL = "https://api.osv.dev"
	}
	return &OSVProvider{client: NewAPIClient(baseURL, nil, 15*time.Second, 20, proxyURLs...)}
}
func (p *OSVProvider) Name() string { return "osv" }

func (p *OSVProvider) MatchBatch(ctx context.Context, components []model.TaskComponent) (map[string][]MatchedVuln, error) {
	result := map[string][]MatchedVuln{}
	type detailTarget struct {
		id, purl  string
		component model.TaskComponent
	}
	targets := map[string]detailTarget{}
	for start := 0; start < len(components); start += 1000 {
		end := start + 1000
		if end > len(components) {
			end = len(components)
		}
		batch := components[start:end]
		queries := make([]map[string]interface{}, len(batch))
		for i, component := range batch {
			queries[i] = map[string]interface{}{"package": map[string]string{"purl": component.PURL}}
		}
		for len(queries) > 0 {
			var response struct {
				Results []struct {
					Vulns []struct {
						ID       string    `json:"id"`
						Modified time.Time `json:"modified"`
					} `json:"vulns"`
					NextPageToken string `json:"next_page_token"`
				} `json:"results"`
			}
			if err := p.client.doJSON(ctx, "POST", "/v1/querybatch", nil, map[string]interface{}{"queries": queries}, &response); err != nil {
				return result, err
			}
			next := make([]map[string]interface{}, 0)
			nextComponents := make([]model.TaskComponent, 0)
			for i, item := range response.Results {
				if i >= len(batch) {
					break
				}
				for _, vulnerability := range item.Vulns {
					key := batch[i].PURL + "\x00" + vulnerability.ID
					targets[key] = detailTarget{id: vulnerability.ID, purl: batch[i].PURL, component: batch[i]}
				}
				if item.NextPageToken != "" {
					next = append(next, map[string]interface{}{"package": map[string]string{"purl": batch[i].PURL}, "page_token": item.NextPageToken})
					nextComponents = append(nextComponents, batch[i])
				}
			}
			queries = next
			batch = nextComponents
		}
	}
	ids := map[string]bool{}
	for _, target := range targets {
		ids[target.id] = true
	}
	details := make(map[string]osvVulnerability, len(ids))
	var lock sync.Mutex
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(10)
	for id := range ids {
		id := id
		group.Go(func() error {
			var vulnerability osvVulnerability
			if err := p.client.doJSON(groupCtx, "GET", "/v1/vulns/"+id, nil, nil, &vulnerability); err != nil {
				return err
			}
			lock.Lock()
			details[id] = vulnerability
			lock.Unlock()
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return result, err
	}
	for _, target := range targets {
		vulnerability, found := details[target.id]
		if found {
			result[target.purl] = append(result[target.purl], convertOSV(vulnerability, target.component))
		}
	}
	return result, nil
}

type osvVulnerability struct {
	ID        string    `json:"id"`
	Aliases   []string  `json:"aliases"`
	Summary   string    `json:"summary"`
	Details   string    `json:"details"`
	Modified  time.Time `json:"modified"`
	Published time.Time `json:"published"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
			PURL      string `json:"purl"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		DatabaseSpecific struct {
			CWEIDs []string `json:"cwe_ids"`
		} `json:"database_specific"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		CWEIDs []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

func convertOSV(vulnerability osvVulnerability, component model.TaskComponent) MatchedVuln {
	result := MatchedVuln{VulnID: vulnerability.ID, Aliases: vulnerability.Aliases, Source: "osv", Title: vulnerability.Summary, Description: vulnerability.Details, Severity: "UNKNOWN", ModifiedAt: &vulnerability.Modified, PublishedAt: &vulnerability.Published, CWEIDs: vulnerability.DatabaseSpecific.CWEIDs}
	if result.Title == "" {
		result.Title = vulnerability.ID
	}
	for _, severity := range vulnerability.Severity {
		if strings.HasPrefix(severity.Type, "CVSS_V") {
			result.CVSSVector = severity.Score
			result.CVSSScore = CVSSv3Score(severity.Score)
			if result.CVSSScore == nil {
				result.CVSSScore = scoreFromString(severity.Score)
			}
		}
	}
	for _, affected := range vulnerability.Affected {
		if affected.Package.PURL != "" && !strings.HasPrefix(component.PURL, affected.Package.PURL+"@") {
			continue
		}
		result.CWEIDs = uniqueStrings(append(result.CWEIDs, affected.DatabaseSpecific.CWEIDs...))
		for _, versionRange := range affected.Ranges {
			introduced, fixed := "", ""
			for _, event := range versionRange.Events {
				if event["introduced"] != "" && event["introduced"] != "0" {
					introduced = event["introduced"]
				}
				if event["fixed"] != "" && fixed == "" {
					fixed = event["fixed"]
				}
			}
			rangeText := ""
			if introduced != "" {
				rangeText = ">=" + introduced
			}
			if fixed != "" {
				if rangeText != "" {
					rangeText += ", "
				}
				rangeText += "<" + fixed
			}
			result.AffectedRange = joinDifferent(result.AffectedRange, rangeText)
			if result.FixedVersion == "" || fixed != "" && compareVersions(fixed, result.FixedVersion) < 0 {
				result.FixedVersion = fixed
			}
		}
	}
	for _, reference := range vulnerability.References {
		result.References = append(result.References, Reference{Type: reference.Type, URL: reference.URL})
	}
	result.Severity = SeverityFromScore(result.CVSSScore)
	result.VulnID = CanonicalID(result)
	return result
}

func (p *OSVProvider) QueryOne(ctx context.Context, purl string) ([]MatchedVuln, error) {
	result, err := p.MatchBatch(ctx, []model.TaskComponent{{PURL: purl}})
	return result[purl], err
}

func rawJSON(value interface{}) json.RawMessage {
	data, _ := json.Marshal(value)
	return data
}

func (p *OSVProvider) String() string { return fmt.Sprintf("OSV(%s)", p.client.baseURL) }
