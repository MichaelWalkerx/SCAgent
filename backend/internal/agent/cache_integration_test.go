package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"scagent/backend/internal/database"
	"scagent/backend/internal/model"
	"scagent/backend/migrations"
)

func TestVulnerabilityAnalysisCacheIntegration(t *testing.T) {
	dsn := os.Getenv("SCAGENT_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SCAGENT_TEST_DB_DSN to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	db, err := database.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := database.Seed(ctx, db, "test-only-password", "http://localhost", "test-model"); err != nil {
		t.Fatal(err)
	}
	tx := db.Begin()
	defer tx.Rollback()
	var admin model.User
	if err := tx.Where("username = ?", "admin").First(&admin).Error; err != nil {
		t.Fatal(err)
	}
	task := model.ScanTask{TaskNo: "AI-CACHE-TEST", Name: "AI 缓存集成验收", DeptID: 1, CreatedBy: admin.ID, SourceType: "UPLOAD", Status: "COMPLETED", Ecosystems: model.JSONB(`["maven"]`), VulnProviders: model.JSONB(`["osv"]`)}
	if err := tx.Create(&task).Error; err != nil {
		t.Fatal(err)
	}
	component := model.TaskComponent{TaskID: task.ID, Ecosystem: "maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", ManifestPath: "pom.xml"}
	if err := tx.Create(&component).Error; err != nil {
		t.Fatal(err)
	}
	vulnerability := model.Vulnerability{VulnID: fmt.Sprintf("AI-CACHE-%d", task.ID), Aliases: model.JSONB(fmt.Sprintf(`["AI-CACHE-%d"]`, task.ID)), Source: "test", Severity: "CRITICAL", CWEIDs: model.JSONB(`[]`), ReferencesJSON: model.JSONB(`[]`)}
	if err := tx.Create(&vulnerability).Error; err != nil {
		t.Fatal(err)
	}
	hit := model.TaskVulnerability{TaskID: task.ID, ComponentID: component.ID, VulnerabilityID: vulnerability.ID, Severity: "CRITICAL", TriageStatus: "OPEN"}
	if err := tx.Create(&hit).Error; err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "pom.xml"), []byte(`<project><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></project>`), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &fakeChatClient{}
	engine := &Engine{db: tx, clientFactory: func(context.Context) (ChatClient, string, error) { return client, "cache-test-model", nil }}
	first, err := engine.AnalyzeVulnerability(ctx, hit.ID, workspace, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.Analysis.CacheHit || first.Analysis.PromptTokens == 0 {
		t.Fatalf("first analysis unexpectedly cached: %#v", first.Analysis)
	}
	requests := len(client.requests)
	second, err := engine.AnalyzeVulnerability(ctx, hit.ID, workspace, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Analysis.CacheHit || second.Analysis.PromptTokens != 0 || second.Analysis.CompletionTokens != 0 {
		t.Fatalf("second analysis did not use zero-token cache: %#v", second.Analysis)
	}
	if len(client.requests) != requests {
		t.Fatal("LLM was called again despite a cache hit")
	}
	var cached model.AIAnalysisCache
	if err := tx.Where("model_name = ?", "cache-test-model").First(&cached).Error; err != nil {
		t.Fatal(err)
	}
	if cached.HitCount != 2 {
		t.Fatalf("cache hit count = %d", cached.HitCount)
	}
}
