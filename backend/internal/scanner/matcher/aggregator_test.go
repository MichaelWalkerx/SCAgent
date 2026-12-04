package matcher

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"scagent/backend/internal/database"
	"scagent/backend/internal/model"
	"scagent/backend/migrations"
)

type recordingProvider struct{ queried []model.TaskComponent }

func (p *recordingProvider) Name() string { return "recording" }
func (p *recordingProvider) MatchBatch(_ context.Context, components []model.TaskComponent) (map[string][]MatchedVuln, error) {
	p.queried = append(p.queried, components...)
	return map[string][]MatchedVuln{}, nil
}

func TestProviderSkipsUnresolvedVersionConstraints(t *testing.T) {
	t.Parallel()
	provider := &recordingProvider{}
	aggregator := NewAggregator(nil, "", nil)
	_, failures := aggregator.queryProviders(context.Background(), []VulnProvider{provider}, []model.TaskComponent{
		{PURL: "", Name: "lodash", Version: "^4.17.20"},
		{PURL: "", Name: "Django", Version: ">=4.2,<5"},
		{PURL: "pkg:npm/lodash@4.17.20", Name: "lodash", Version: "4.17.20"},
	}, func(_, _ string) {})
	if len(failures) != 0 || len(provider.queried) != 1 || provider.queried[0].PURL != "pkg:npm/lodash@4.17.20" {
		t.Fatalf("unresolved constraints must not reach providers: %#v, %v", provider.queried, failures)
	}
	for _, component := range provider.queried {
		if strings.ContainsAny(component.Version, "^<>,") {
			t.Fatalf("version constraint sent as an exact version: %#v", component)
		}
	}
}

func TestPersistedSummaryCountsEveryComponentHitWithPostgreSQL(t *testing.T) {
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
	department := model.Department{Name: "漏洞汇总测试", Code: "SUMMARY_" + suffix}
	if err := tx.Create(&department).Error; err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "summary_" + suffix, Email: suffix + "@summary.test", DisplayName: "汇总测试", PasswordHash: "not-used", DeptID: department.ID}
	if err := tx.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	task := model.ScanTask{TaskNo: "SUMMARY-" + suffix, Name: "漏洞汇总测试", DeptID: department.ID, CreatedBy: user.ID, SourceType: "UPLOAD", Status: "PENDING", Ecosystems: model.JSONB(`["npm"]`), VulnProviders: model.JSONB(`["osv"]`)}
	if err := tx.Create(&task).Error; err != nil {
		t.Fatal(err)
	}
	for index, severity := range []string{"CRITICAL", "HIGH", "UNKNOWN"} {
		component := model.TaskComponent{TaskID: task.ID, Ecosystem: "npm", Name: fmt.Sprintf("summary-%d", index), Version: "1.0.0", PURL: fmt.Sprintf("pkg:npm/summary-%d@1.0.0", index), DependencyDepth: 1}
		if err := tx.Create(&component).Error; err != nil {
			t.Fatal(err)
		}
		vulnerability := model.Vulnerability{VulnID: fmt.Sprintf("SUMMARY-%s-%d", suffix, index), Aliases: model.JSONB(`[]`), Source: "osv", Title: "汇总测试", Severity: severity, CWEIDs: model.JSONB(`[]`), ReferencesJSON: model.JSONB(`[]`), RawPayload: model.JSONB(`{}`)}
		if err := tx.Create(&vulnerability).Error; err != nil {
			t.Fatal(err)
		}
		hit := model.TaskVulnerability{TaskID: task.ID, ComponentID: component.ID, VulnerabilityID: vulnerability.ID, MatchedProvider: "osv", Severity: severity, TriageStatus: "OPEN"}
		if err := tx.Create(&hit).Error; err != nil {
			t.Fatal(err)
		}
	}
	aggregator := NewAggregator(tx, "", nil)
	summary, err := aggregator.persistedSummary(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	expected := Summary{Total: 3, Critical: 1, High: 1}
	if summary != expected {
		t.Fatalf("summary = %#v, want %#v", summary, expected)
	}
}
