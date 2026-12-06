package service

import (
	"context"
	"time"

	"gorm.io/gorm"
	"scagent/backend/internal/model"
)

type triageSnapshot struct {
	PURL          string `gorm:"column:purl"`
	VulnID        string `gorm:"column:vuln_id"`
	TriageStatus  string
	TriageComment string
	AssigneeID    *int64
	DueDate       *time.Time
	FixPRURL      string
	TriagedBy     *int64
	TriagedAt     *time.Time
}

func (e *ScanExecutor) restoreTriage(ctx context.Context, taskID int64, history []triageSnapshot) (int64, error) {
	var restored int64
	if len(history) == 0 {
		return 0, nil
	}
	err := e.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, snapshot := range history {
			components := tx.Model(&model.TaskComponent{}).Select("id").Where("task_id = ? AND purl = ?", taskID, snapshot.PURL)
			vulnerabilities := tx.Model(&model.Vulnerability{}).Select("id").Where("vuln_id = ?", snapshot.VulnID)
			result := tx.Model(&model.TaskVulnerability{}).Where("task_id = ? AND component_id IN (?) AND vulnerability_id IN (?)", taskID, components, vulnerabilities).Updates(map[string]interface{}{
				"triage_status": snapshot.TriageStatus, "triage_comment": snapshot.TriageComment,
				"assignee_id": snapshot.AssigneeID, "due_date": snapshot.DueDate, "fix_pr_url": snapshot.FixPRURL,
				"triaged_by": snapshot.TriagedBy, "triaged_at": snapshot.TriagedAt,
			})
			if result.Error != nil {
				return result.Error
			}
			restored += result.RowsAffected
		}
		return nil
	})
	return restored, err
}
