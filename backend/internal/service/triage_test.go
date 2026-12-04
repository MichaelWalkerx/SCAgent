package service

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm/schema"
	"scagent/backend/internal/database"
	"scagent/backend/internal/model"
	"scagent/backend/migrations"
)

func TestTriageSnapshotUsesPURLColumn(t *testing.T) {
	t.Parallel()
	parsed, err := schema.Parse(&triageSnapshot{}, &sync.Map{}, schema.NamingStrategy{})
	if err != nil {
		t.Fatal(err)
	}
	for field, column := range map[string]string{"PURL": "purl", "VulnID": "vuln_id", "TriageStatus": "triage_status", "TriageComment": "triage_comment", "TriagedBy": "triaged_by", "TriagedAt": "triaged_at"} {
		if actual := parsed.LookUpField(field).DBName; actual != column {
			t.Errorf("%s maps to %q, want %q", field, actual, column)
		}
	}
}

func TestRestoreTriageAcrossRescanWithPostgreSQL(t *testing.T) {
	dsn := os.Getenv("SCAGENT_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SCAGENT_TEST_DB_DSN to run PostgreSQL integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := database.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := db.DB()
	defer sqlDB.Close()
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	tx := db.WithContext(ctx).Begin()
	defer tx.Rollback()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	department := model.Department{Name: "重扫处置测试", Code: "TRIAGE_" + suffix}
	user := model.User{Username: "triage_" + suffix, Email: suffix + "@triage.test", DisplayName: "处置测试", PasswordHash: "not-used"}
	if err := tx.Create(&department).Error; err != nil {
		t.Fatal(err)
	}
	user.DeptID = department.ID
	if err := tx.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	task := model.ScanTask{TaskNo: "TRIAGE-" + suffix, Name: "重扫处置测试", DeptID: department.ID, CreatedBy: user.ID, SourceType: "UPLOAD", Status: "PENDING", Ecosystems: model.JSONB(`["npm"]`), VulnProviders: model.JSONB(`["osv"]`)}
	if err := tx.Create(&task).Error; err != nil {
		t.Fatal(err)
	}
	purl := "pkg:npm/triage-restore@1.0.0"
	oldComponent := model.TaskComponent{TaskID: task.ID, Ecosystem: "npm", Name: "triage-restore", Version: "1.0.0", PURL: purl, ManifestPath: "package-lock.json", DependencyDepth: 1}
	vulnerability := model.Vulnerability{VulnID: "TRIAGE-" + suffix, Aliases: model.JSONB(`[]`), Source: "osv", Title: "重扫处置测试", Severity: "HIGH", CWEIDs: model.JSONB(`[]`), ReferencesJSON: model.JSONB(`[]`), RawPayload: model.JSONB(`{}`)}
	if err := tx.Create(&oldComponent).Error; err != nil {
		t.Fatal(err)
	}
	if err := tx.Create(&vulnerability).Error; err != nil {
		t.Fatal(err)
	}
	triagedAt := time.Now().UTC().Truncate(time.Microsecond)
	oldHit := model.TaskVulnerability{TaskID: task.ID, ComponentID: oldComponent.ID, VulnerabilityID: vulnerability.ID, MatchedProvider: "osv", Severity: "HIGH", TriageStatus: "CONFIRMED", TriageComment: "人工确认后重扫", TriagedBy: &user.ID, TriagedAt: &triagedAt}
	if err := tx.Create(&oldHit).Error; err != nil {
		t.Fatal(err)
	}
	var history []triageSnapshot
	if err := tx.Table("task_vulnerabilities").Select("task_components.purl, vulnerabilities.vuln_id, task_vulnerabilities.triage_status, task_vulnerabilities.triage_comment, task_vulnerabilities.triaged_by, task_vulnerabilities.triaged_at").Joins("JOIN task_components ON task_components.id = task_vulnerabilities.component_id").Joins("JOIN vulnerabilities ON vulnerabilities.id = task_vulnerabilities.vulnerability_id").Where("task_vulnerabilities.task_id = ?", task.ID).Scan(&history).Error; err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].PURL != purl || history[0].VulnID != vulnerability.VulnID {
		t.Fatalf("snapshot did not preserve the join keys: %#v", history)
	}
	if err := tx.Delete(&oldComponent).Error; err != nil {
		t.Fatal(err)
	}
	newComponent := model.TaskComponent{TaskID: task.ID, Ecosystem: "npm", Name: "triage-restore", Version: "1.0.0", PURL: purl, ManifestPath: "package-lock.json", DependencyDepth: 1}
	if err := tx.Create(&newComponent).Error; err != nil {
		t.Fatal(err)
	}
	newHit := model.TaskVulnerability{TaskID: task.ID, ComponentID: newComponent.ID, VulnerabilityID: vulnerability.ID, MatchedProvider: "osv", Severity: "HIGH", TriageStatus: "OPEN"}
	if err := tx.Create(&newHit).Error; err != nil {
		t.Fatal(err)
	}
	executor := &ScanExecutor{db: tx}
	restored, err := executor.restoreTriage(ctx, task.ID, history)
	if err != nil || restored != 1 {
		t.Fatalf("restored = %d, error = %v", restored, err)
	}
	var actual model.TaskVulnerability
	if err := tx.First(&actual, newHit.ID).Error; err != nil {
		t.Fatal(err)
	}
	if actual.TriageStatus != "CONFIRMED" || actual.TriageComment != "人工确认后重扫" || actual.TriagedBy == nil || *actual.TriagedBy != user.ID || actual.TriagedAt == nil || !actual.TriagedAt.Equal(triagedAt) {
		t.Fatalf("triage was not restored: %#v", actual)
	}
}
