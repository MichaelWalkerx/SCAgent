package migrations

import (
	"strings"
	"testing"
)

func TestInitialMigrationContainsAllBusinessTables(t *testing.T) {
	content, err := files.ReadFile("001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{
		"departments", "users", "roles", "permissions", "user_roles", "role_permissions",
		"git_configs", "scan_tasks", "scan_task_logs", "task_components", "vulnerabilities",
		"task_vulnerabilities", "ai_analyses", "system_integrations", "audit_logs",
	}
	for _, table := range expected {
		if !strings.Contains(string(content), "CREATE TABLE IF NOT EXISTS "+table+" (") {
			t.Errorf("migration does not create %s", table)
		}
	}
	if strings.Contains(string(content), "BEGIN;") || strings.Contains(string(content), "COMMIT;") {
		t.Fatal("transaction boundaries belong to the migration runner")
	}
}

func TestMavenComponentMetadataMigration(t *testing.T) {
	content, err := files.ReadFile("002_maven_component_meta.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"scope", "resolution_source", "confidence", "unresolved_reason", "idx_task_components_source"} {
		if !strings.Contains(string(content), expected) {
			t.Errorf("Maven metadata migration does not contain %s", expected)
		}
	}
}
