package service

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"
	"scagent/backend/internal/model"
	"scagent/backend/internal/scanner/license"
)

func sampleReportData() ReportData {
	now := time.Now()
	confidence := 0.9
	return ReportData{
		Task:             ReportTask{TaskNo: "SCA-TEST-001", Name: "中文商业报告验收", DepartmentName: "安全研发部", CreatorName: "测试员", ComponentCount: 2, VulnTotal: 1, VulnCritical: 1, StartedAt: &now, FinishedAt: &now},
		Components:       []model.TaskComponent{{Name: "safe", Version: "1.0.0", License: "MIT", LicenseRisk: license.Permissive}, {Name: "copyleft", Version: "2.0.0", License: "GPL-3.0", LicenseRisk: license.StrongCopyleft}},
		Vulnerabilities:  []model.TaskVulnerability{{ID: 1, Severity: "CRITICAL", FixedVersion: "2.0.0", Component: model.TaskComponent{Name: "unsafe", Version: "1.0.0"}, Vulnerability: model.Vulnerability{VulnID: "CVE-2026-0001"}, LatestAI: &model.AIAnalysis{RiskVerdict: "REACHABLE", Confidence: &confidence, RemediationPlan: "升级并执行回归测试"}}},
		ExecutiveSummary: "存在严重漏洞，应优先升级并完成业务回归。",
	}
}

func TestCommercialExcelReport(t *testing.T) {
	content, err := NewReportGenerator().Excel(sampleReportData())
	if err != nil {
		t.Fatal(err)
	}
	document, err := excelize.OpenReader(bytes.NewReader(content))
	if err != nil {
		t.Fatalf("generated workbook cannot be opened: %v", err)
	}
	defer document.Close()
	sheets := document.GetSheetList()
	if len(sheets) != 3 || sheets[0] != "执行总览" || sheets[1] != "漏洞整改台账" || sheets[2] != "开源组件与许可证清单" {
		t.Fatalf("unexpected sheets: %#v", sheets)
	}
	value, err := document.GetCellValue("执行总览", "B3")
	if err != nil || value != "中文商业报告验收" {
		t.Fatalf("Chinese task name = %q, error = %v", value, err)
	}
}

func TestCommercialPDFReportWithChineseFont(t *testing.T) {
	font := os.Getenv("SCAGENT_TEST_PDF_FONT")
	if font == "" {
		t.Skip("set SCAGENT_TEST_PDF_FONT to validate embedded Chinese PDF output")
	}
	content, err := NewReportGenerator().PDF(sampleReportData(), font)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(content, []byte("%PDF-")) || len(content) < 10000 {
		t.Fatalf("invalid PDF output: %d bytes", len(content))
	}
}
