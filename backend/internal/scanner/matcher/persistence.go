package matcher

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"scagent/backend/internal/model"
)

func (a *Aggregator) persistMatches(ctx context.Context, taskID int64, components []model.TaskComponent, matches map[string][]MatchedVuln) error {
	return a.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, component := range components {
			for _, matched := range matches[componentMatchKey(component)] {
				vulnerability, err := persistVulnerability(tx, matched)
				if err != nil {
					return err
				}
				hit := model.TaskVulnerability{TaskID: taskID, ComponentID: component.ID, VulnerabilityID: vulnerability.ID, MatchedProvider: matched.Source, AffectedRange: truncate(matched.AffectedRange, 255), FixedVersion: truncate(matched.FixedVersion, 128), Severity: matched.Severity, IsMalware: matched.IsMalware, TriageStatus: "OPEN"}
				if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "task_id"}, {Name: "component_id"}, {Name: "vulnerability_id"}}, DoUpdates: clause.AssignmentColumns([]string{"matched_provider", "affected_range", "fixed_version", "severity", "is_malware"})}).Create(&hit).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func persistVulnerability(tx *gorm.DB, matched MatchedVuln) (*model.Vulnerability, error) {
	matched.VulnID = CanonicalID(matched)
	matched.Aliases = normalizeIDs(append(matched.Aliases, matched.VulnID))
	aliases, _ := json.Marshal(matched.Aliases)
	cwes, _ := json.Marshal(matched.CWEIDs)
	references, _ := json.Marshal(matched.References)
	raw, _ := json.Marshal(matched.RawPayload)
	if matched.RawPayload == nil {
		raw, _ = json.Marshal(map[string]interface{}{"source": matched.Source, "aliases": matched.Aliases})
	}
	var candidates []model.Vulnerability
	query := tx.Where("vuln_id IN ?", matched.Aliases)
	for _, alias := range matched.Aliases {
		encoded, _ := json.Marshal([]string{alias})
		query = query.Or("aliases @> ?", string(encoded))
	}
	if err := query.Find(&candidates).Error; err != nil {
		return nil, err
	}
	var primary *model.Vulnerability
	for i := range candidates {
		if candidates[i].VulnID == matched.VulnID {
			primary = &candidates[i]
			break
		}
	}
	if primary == nil && len(candidates) > 0 {
		primary = &candidates[0]
	}
	if primary == nil {
		primary = &model.Vulnerability{VulnID: matched.VulnID}
	}
	primary.Aliases = aliases
	primary.Source = matched.Source
	primary.Title = truncate(matched.Title, 512)
	primary.Description = matched.Description
	primary.Severity = matched.Severity
	primary.CVSSScore = matched.CVSSScore
	primary.CVSSVector = truncate(matched.CVSSVector, 128)
	primary.CWEIDs = cwes
	primary.ReferencesJSON = references
	primary.PublishedAt = matched.PublishedAt
	primary.ModifiedAt = matched.ModifiedAt
	primary.RawPayload = raw
	primary.CachedAt = time.Now().UTC()
	if primary.ID == 0 {
		if err := tx.Create(primary).Error; err != nil {
			return nil, err
		}
	} else if err := tx.Save(primary).Error; err != nil {
		return nil, err
	}
	for i := range candidates {
		duplicate := &candidates[i]
		if duplicate.ID == primary.ID {
			continue
		}
		var links []model.TaskVulnerability
		if err := tx.Where("vulnerability_id = ?", duplicate.ID).Find(&links).Error; err != nil {
			return nil, err
		}
		for _, link := range links {
			if err := tx.Exec(`INSERT INTO task_vulnerabilities(task_id, component_id, vulnerability_id, matched_provider, affected_range, fixed_version, severity, triage_status, triage_comment, triaged_by, triaged_at, created_at)
				SELECT task_id, component_id, ?, matched_provider, affected_range, fixed_version, severity, triage_status, triage_comment, triaged_by, triaged_at, created_at FROM task_vulnerabilities WHERE id = ?
				ON CONFLICT (task_id, component_id, vulnerability_id) DO NOTHING`, primary.ID, link.ID).Error; err != nil {
				return nil, err
			}
		}
		if err := tx.Where("vulnerability_id = ?", duplicate.ID).Delete(&model.TaskVulnerability{}).Error; err != nil {
			return nil, err
		}
		if err := tx.Delete(&model.Vulnerability{}, duplicate.ID).Error; err != nil {
			return nil, err
		}
	}
	return primary, nil
}

func truncate(value string, maximum int) string {
	runes := []rune(value)
	if len(runes) <= maximum {
		return value
	}
	return string(runes[:maximum])
}

func (s Summary) String() string {
	return fmt.Sprintf("%d vulnerabilities (%d critical, %d high)", s.Total, s.Critical, s.High)
}
