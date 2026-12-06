package service_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"scagent/backend/internal/database"
	"scagent/backend/internal/middleware"
	"scagent/backend/internal/model"
	"scagent/backend/internal/service"
	"scagent/backend/migrations"
)

func TestAssetSearchDepartmentScopeAndLatestOnly(t *testing.T) {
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
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	deptA := model.Department{ParentID: 1, Ancestors: "0,1", Name: "反查部门 A", Code: "ASSET_A_" + suffix}
	deptB := model.Department{ParentID: 1, Ancestors: "0,1", Name: "反查部门 B", Code: "ASSET_B_" + suffix}
	if err := tx.Create(&deptA).Error; err != nil {
		t.Fatal(err)
	}
	if err := tx.Create(&deptB).Error; err != nil {
		t.Fatal(err)
	}
	creatorA := model.User{DeptID: deptA.ID, Username: "asset_a_" + suffix, Email: "asset_a_" + suffix + "@example.test", DisplayName: "部门 A 负责人", PasswordHash: "unused"}
	if err := tx.Create(&creatorA).Error; err != nil {
		t.Fatal(err)
	}
	creatorB := model.User{DeptID: deptB.ID, Username: "asset_b_" + suffix, Email: "asset_b_" + suffix + "@example.test", DisplayName: "部门 B 负责人", PasswordHash: "unused"}
	if err := tx.Create(&creatorB).Error; err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-time.Hour)
	newTime := time.Now()
	createTask := func(name string, deptID, creatorID int64, finished time.Time) model.ScanTask {
		task := model.ScanTask{TaskNo: "ASSET-" + suffix + "-" + fmt.Sprint(finished.UnixNano()) + "-" + fmt.Sprint(deptID), Name: name, DeptID: deptID, CreatedBy: creatorID, SourceType: "UPLOAD", Status: "COMPLETED", Ecosystems: model.JSONB(`["maven"]`), VulnProviders: model.JSONB(`["osv"]`), FinishedAt: &finished}
		if err := tx.Create(&task).Error; err != nil {
			t.Fatal(err)
		}
		return task
	}
	oldTask := createTask("Log4j 应急项目", deptA.ID, creatorA.ID, oldTime)
	newTask := createTask("Log4j 应急项目", deptA.ID, creatorA.ID, newTime)
	otherTask := createTask("Log4j 应急项目", deptB.ID, creatorB.ID, newTime)
	for _, fixture := range []struct {
		task    model.ScanTask
		version string
	}{{oldTask, "2.14.0"}, {newTask, "2.14.1"}, {otherTask, "2.14.1"}} {
		component := model.TaskComponent{TaskID: fixture.task.ID, Ecosystem: "maven", Name: "org.apache.logging.log4j:log4j-core", Version: fixture.version, PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@" + fixture.version, License: "Apache-2.0", LicenseRisk: "PERMISSIVE", ManifestPath: "pom.xml"}
		if err := tx.Create(&component).Error; err != nil {
			t.Fatal(err)
		}
	}
	principal := &middleware.Principal{User: model.User{ID: creatorA.ID, DeptID: deptA.ID, Department: deptA}, DataScope: "DEPT_ONLY"}
	result, err := service.NewAssetSearchService(tx).Search(ctx, principal, service.AssetSearchParams{Keyword: "log4j-core", LatestOnly: true, Page: 1, PageSize: 20})
	if err != nil {
		t.Fatal(err)
	}
	if result.Total != 1 || len(result.Items) != 1 || result.Items[0].TaskID != newTask.ID || result.Items[0].DeptID != deptA.ID || result.Items[0].Version != "2.14.1" {
		t.Fatalf("department isolation or latest-only failed: %#v", result)
	}
	if result.Stats.AffectedTasks != 1 || result.Stats.Departments != 1 {
		t.Fatalf("statistics leak data: %#v", result.Stats)
	}
}
