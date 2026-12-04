package migrations_test

import (
	"context"
	"os"
	"testing"
	"time"

	"scagent/backend/internal/database"
	"scagent/backend/migrations"
)

func TestApplyAndSeedAreIdempotent(t *testing.T) {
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
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatalf("second migration run must be idempotent: %v", err)
	}
	if err := database.Seed(ctx, db, "test-only-admin-password-not-for-production", "https://api.openai.com/v1", "gpt-4o-mini"); err != nil {
		t.Fatal(err)
	}
	minimums := map[string]int64{"departments": 1, "roles": 4, "permissions": 15, "users": 1, "system_integrations": 5}
	beforeSecondSeed := map[string]int64{}
	for table, minimum := range minimums {
		var actual int64
		if err := db.Raw("SELECT COUNT(*) FROM " + table).Scan(&actual).Error; err != nil {
			t.Fatal(err)
		}
		if actual < minimum {
			t.Errorf("%s count = %d, want at least %d", table, actual, minimum)
		}
		beforeSecondSeed[table] = actual
	}
	if err := database.Seed(ctx, db, "test-only-admin-password-not-for-production", "https://api.openai.com/v1", "gpt-4o-mini"); err != nil {
		t.Fatalf("second seed run must be idempotent: %v", err)
	}
	for table, expected := range beforeSecondSeed {
		var actual int64
		if err := db.Raw("SELECT COUNT(*) FROM " + table).Scan(&actual).Error; err != nil {
			t.Fatal(err)
		}
		if actual != expected {
			t.Errorf("second seed changed %s count from %d to %d", table, expected, actual)
		}
	}
	var sequenceDepartmentID int64
	if err := db.Raw(`INSERT INTO departments(parent_id, ancestors, name, code)
		SELECT id, ancestors || ',' || id, '自增序列验收', ? FROM departments WHERE code = 'ROOT' RETURNING id`, "SEQUENCE_TEST_"+time.Now().Format("150405.000000000")).Scan(&sequenceDepartmentID).Error; err != nil {
		t.Fatalf("creating a department after seeding must not conflict with its explicit root ID: %v", err)
	}
	if sequenceDepartmentID <= 1 {
		t.Fatalf("generated department ID = %d, expected a new BIGSERIAL value", sequenceDepartmentID)
	}
	if err := db.Exec("DELETE FROM departments WHERE id = ?", sequenceDepartmentID).Error; err != nil {
		t.Fatal(err)
	}
}
