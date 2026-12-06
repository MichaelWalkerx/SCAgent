package handler

import (
	"bytes"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"
	"scagent/backend/internal/service"
)

func TestAssetSearchWorkbook(t *testing.T) {
	rows := []service.AssetComponentRow{{ComponentID: 1, TaskID: 2, TaskNo: "SCA-001", TaskName: "Log4j 应急", DepartmentName: "安全部", CreatorName: "负责人", Ecosystem: "maven", ComponentName: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", ManifestPath: "pom.xml", LastScannedAt: time.Now()}}
	document, err := buildAssetSearchWorkbook(rows, service.AssetSearchStats{AffectedTasks: 1, Departments: 1, Versions: []service.AssetVersionCount{{Version: "2.14.1", Count: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	defer document.Close()
	buffer, err := document.WriteToBuffer()
	if err != nil {
		t.Fatal(err)
	}
	opened, err := excelize.OpenReader(bytes.NewReader(buffer.Bytes()))
	if err != nil {
		t.Fatalf("asset workbook cannot be opened: %v", err)
	}
	defer opened.Close()
	value, err := opened.GetCellValue("组件反查", "F2")
	if err != nil || value != "org.apache.logging.log4j:log4j-core" {
		t.Fatalf("component cell = %q, error=%v", value, err)
	}
	if len(opened.GetSheetList()) != 2 {
		t.Fatalf("sheets = %#v", opened.GetSheetList())
	}
}
