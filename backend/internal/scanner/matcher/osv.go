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
		id, key   string
		component model.TaskComponent
	}
	targets := map[string]detailTarget{}
	queryable := make([]model.TaskComponent, 0, len(components))
	for _, component := range components {
		if buildOSVQuery(component) != nil {
			queryable = append(queryable, component)
		}
	}
	for start := 0; start < len(queryable); start += 1000 {
		end := start + 1000
		if end > len(queryable) {
			end = len(queryable)
		}
		batch := queryable[start:end]
		queries := make([]map[string]interface{}, len(batch))
		for index, component := range batch {
			queries[index] = buildOSVQuery(component)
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
			for index, item := range response.Results {
				if index >= len(batch) {
					break
				}
				key := componentMatchKey(batch[index])
				for _, vulnerability := range item.Vulns {
					targets[key+"\x00"+vulnerability.ID] = detailTarget{id: vulnerability.ID, key: key, component: batch[index]}
				}
				if item.NextPageToken != "" {
					query := buildOSVQuery(batch[index])
					query["page_token"] = item.NextPageToken
					next = append(next, query)
					nextComponents = append(nextComponents, batch[index])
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
			result[target.key] = append(result[target.key], convertOSV(vulnerability, target.component))
		}
	}
	return result, nil
}

func buildOSVQuery(component model.TaskComponent) map[string]interface{} {
	if (component.Ecosystem == "conan" || component.Ecosystem == "generic") && component.GitCommit != "" {
		return map[string]interface{}{"commit": strings.ToLower(component.GitCommit)}
	}
	if component.PURL == "" {
		return nil
	}
	switch component.Ecosystem {
	case "cargo":
		return map[string]interface{}{"package": map[string]string{"purl": component.PURL, "name": component.Name, "ecosystem": "crates.io"}}
	case "nuget":
		return map[string]interface{}{"package": map[string]string{"purl": component.PURL, "name": component.Name, "ecosystem": "NuGet"}}
	case "conan", "generic":
		ossFuzzNames := map[string]string{"openssl": "openssl", "zlib": "zlib", "curl": "curl", "libxml2": "libxml2", "sqlite": "sqlite3", "sqlite3": "sqlite3", "ffmpeg": "ffmpeg"}
		name := ossFuzzNames[strings.ToLower(component.Name)]
		if name == "" {
			return nil
		}
		query := map[string]interface{}{"package": map[string]string{"name": name, "ecosystem": "OSS-Fuzz"}}
		if component.Version != "" {
			query["version"] = component.Version
		}
		return query
	default:
		return map[string]interface{}{"package": map[string]string{"purl": component.PURL}}
	}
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
