package matcher

import (
	"context"
	"time"

	"scagent/backend/internal/model"
)

type Reference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type MatchedVuln struct {
	VulnID        string      `json:"vuln_id"`
	Aliases       []string    `json:"aliases"`
	Source        string      `json:"source"`
	Title         string      `json:"title"`
	Description   string      `json:"description"`
	Severity      string      `json:"severity"`
	IsMalware     bool        `json:"is_malware"`
	CVSSScore     *float64    `json:"cvss_score"`
	CVSSVector    string      `json:"cvss_vector"`
	CWEIDs        []string    `json:"cwe_ids"`
	References    []Reference `json:"references"`
	AffectedRange string      `json:"affected_range"`
	FixedVersion  string      `json:"fixed_version"`
	PublishedAt   *time.Time  `json:"published_at"`
	ModifiedAt    *time.Time  `json:"modified_at"`
	RawPayload    interface{} `json:"raw_payload,omitempty"`
}

type VulnProvider interface {
	Name() string
	MatchBatch(ctx context.Context, components []model.TaskComponent) (map[string][]MatchedVuln, error)
}

type Summary struct {
	Total    int
	Critical int
	High     int
	Medium   int
	Low      int
}

type Progress func(level, message string)

type Engine interface {
	Match(ctx context.Context, task *model.ScanTask, components []model.TaskComponent, progress Progress) (Summary, error)
}
