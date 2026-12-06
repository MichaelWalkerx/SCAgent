package service

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"
	"github.com/xuri/excelize/v2"
	"scagent/backend/internal/model"
	"scagent/backend/internal/scanner/license"
)

var ErrCJKFontUnavailable = errors.New("a Chinese TrueType font is required for PDF reports; set SCAGENT_PDF_FONT_PATH")

type ReportTask struct {
	ID             int64
	TaskNo         string
	Name           string
	DepartmentName string
	CreatorName    string
	Status         string
	ComponentCount int
	VulnTotal      int
	VulnCritical   int
	VulnHigh       int
	VulnMedium     int
	VulnLow        int
	StartedAt      *time.Time
	FinishedAt     *time.Time
}

type ReportData struct {
	Task             ReportTask
	Components       []model.TaskComponent
	Vulnerabilities  []model.TaskVulnerability
	ExecutiveSummary string
}

type ReportGenerator struct{}

func NewReportGenerator() *ReportGenerator { return &ReportGenerator{} }

func (g *ReportGenerator) Excel(data ReportData) ([]byte, error) {
	document := excelize.NewFile()
	defer document.Close()
	document.SetSheetName("Sheet1", "执行总览")
	buildReportOverview(document, data)
	buildVulnerabilityLedger(document, data.Vulnerabilities)
	buildComponentLedger(document, data.Components)
	buffer, err := document.WriteToBuffer()
	if err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func buildReportOverview(document *excelize.File, data ReportData) {
	licenseCounts := map[string]int{}
	for _, component := range data.Components {
		risk := component.LicenseRisk
		if risk == "" {
			risk = license.Classify(component.License)
		}
		licenseCounts[risk]++
	}
	rows := [][]interface{}{
		{"SCAgent 软件成分与漏洞整改报告"},
		{"任务编号", data.Task.TaskNo}, {"任务名称", data.Task.Name}, {"所属部门", data.Task.DepartmentName},
		{"负责人", data.Task.CreatorName}, {"任务状态", data.Task.Status}, {"组件总数", data.Task.ComponentCount},
		{"漏洞总数", data.Task.VulnTotal}, {"严重", data.Task.VulnCritical}, {"高危", data.Task.VulnHigh},
		{"中危", data.Task.VulnMedium}, {"低危", data.Task.VulnLow}, {"综合风险评分", riskScore(data.Task)},
		{"开始时间", formatReportTime(data.Task.StartedAt)}, {"完成时间", formatReportTime(data.Task.FinishedAt)},
		{}, {"许可证风险", "组件数"}, {"强传染性 (STRONG_COPYLEFT)", licenseCounts[license.StrongCopyleft]},
		{"弱传染性 (WEAK_COPYLEFT)", licenseCounts[license.WeakCopyleft]}, {"宽松许可 (PERMISSIVE)", licenseCounts[license.Permissive]},
		{"未知 (UNKNOWN)", licenseCounts[license.Unknown]},
	}
	for rowIndex, values := range rows {
		for columnIndex, value := range values {
			cell, _ := excelize.CoordinatesToCellName(columnIndex+1, rowIndex+1)
			document.SetCellValue("执行总览", cell, value)
		}
	}
	document.SetColWidth("执行总览", "A", "A", 36)
	document.SetColWidth("执行总览", "B", "B", 72)
}

func buildVulnerabilityLedger(document *excelize.File, vulnerabilities []model.TaskVulnerability) {
	document.NewSheet("漏洞整改台账")
	headers := []string{"漏洞编号", "等级", "CVSS", "组件", "版本", "修复版本", "投毒告警", "AI 可达性", "整改人", "SLA 截止时间", "处置状态", "处置备注", "修复 PR"}
	writeReportHeader(document, "漏洞整改台账", headers)
	for rowIndex, hit := range vulnerabilities {
		verdict, malware := "", "否"
		if hit.LatestAI != nil {
			verdict = hit.LatestAI.RiskVerdict
		}
		if hit.IsMalware {
			malware = "是"
		}
		values := []interface{}{hit.Vulnerability.VulnID, hit.Severity, hit.Vulnerability.CVSSScore, hit.Component.Name, hit.Component.Version, hit.FixedVersion, malware, verdict, hit.AssigneeName, formatReportTime(hit.DueDate), hit.TriageStatus, hit.TriageComment, hit.FixPRURL}
		writeReportRow(document, "漏洞整改台账", rowIndex+2, values)
	}
	formatReportSheet(document, "漏洞整改台账", len(headers))
}

func buildComponentLedger(document *excelize.File, components []model.TaskComponent) {
	document.NewSheet("开源组件与许可证清单")
	headers := []string{"生态", "组件", "版本", "PURL", "解析来源", "直接/传递", "依赖深度", "许可证", "风险分级", "安装脚本", "清单路径"}
	writeReportHeader(document, "开源组件与许可证清单", headers)
	for rowIndex, component := range components {
		direct := "传递"
		if component.IsDirect {
			direct = "直接"
		}
		installScript := "否"
		if component.HasInstallScript {
			installScript = "是"
		}
		risk := component.LicenseRisk
		if risk == "" {
			risk = license.Classify(component.License)
		}
		values := []interface{}{component.Ecosystem, component.Name, component.Version, component.PURL, component.ResolutionSource, direct, component.DependencyDepth, component.License, risk, installScript, component.ManifestPath}
		writeReportRow(document, "开源组件与许可证清单", rowIndex+2, values)
	}
	formatReportSheet(document, "开源组件与许可证清单", len(headers))
}

func writeReportHeader(document *excelize.File, sheet string, headers []string) {
	writeReportRow(document, sheet, 1, stringSliceToInterfaces(headers))
}

func writeReportRow(document *excelize.File, sheet string, row int, values []interface{}) {
	for column, value := range values {
		cell, _ := excelize.CoordinatesToCellName(column+1, row)
		document.SetCellValue(sheet, cell, value)
	}
}

func formatReportSheet(document *excelize.File, sheet string, columns int) {
	last, _ := excelize.ColumnNumberToName(columns)
	document.SetColWidth(sheet, "A", last, 20)
	document.SetPanes(sheet, &excelize.Panes{Freeze: true, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft"})
}

func stringSliceToInterfaces(values []string) []interface{} {
	result := make([]interface{}, len(values))
	for index, value := range values {
		result[index] = value
	}
	return result
}

func riskScore(task ReportTask) int {
	score := 100 - task.VulnCritical*20 - task.VulnHigh*10 - task.VulnMedium*3 - task.VulnLow
	if score < 0 {
		return 0
	}
	return score
}

func formatReportTime(value *time.Time) string {
	if value == nil {
		return ""
	}
	return value.Local().Format("2006-01-02 15:04:05")
}

func ResolveCJKFontPath() (string, error) {
	candidates := []string{strings.TrimSpace(os.Getenv("SCAGENT_PDF_FONT_PATH"))}
	if runtimeFont := strings.TrimSpace(os.Getenv("SCAGENT_RUNTIME_FONT_PATH")); runtimeFont != "" {
		candidates = append(candidates, runtimeFont)
	}
	candidates = append(candidates,
		"C:/Windows/Fonts/simhei.ttf", "C:/Windows/Fonts/msyh.ttf",
		"/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
		"/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
		"/System/Library/Fonts/PingFang.ttc",
	)
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			absolute, err := filepath.Abs(candidate)
			if err == nil {
				return absolute, nil
			}
		}
	}
	return "", ErrCJKFontUnavailable
}

func (g *ReportGenerator) PDF(data ReportData, fontPath string) ([]byte, error) {
	if fontPath == "" {
		resolved, err := ResolveCJKFontPath()
		if err != nil {
			return nil, err
		}
		fontPath = resolved
	}
	document := fpdf.New("P", "mm", "A4", "")
	document.SetTitle("SCAgent "+data.Task.TaskNo, true)
	document.SetMargins(16, 16, 16)
	document.AddUTF8Font("cjk", "", fontPath)
	document.SetAutoPageBreak(true, 18)
	document.AddPage()
	if err := document.Error(); err != nil {
		return nil, fmt.Errorf("load Chinese report font: %w", err)
	}
	document.SetFont("cjk", "", 24)
	if err := document.Error(); err != nil {
		return nil, fmt.Errorf("initialize Chinese report font: %w", err)
	}
	document.Ln(38)
	pdfCenter(document, 12, "SCAgent 软件成分与漏洞整改报告")
	document.Ln(8)
	document.SetFont("cjk", "", 15)
	pdfCenter(document, 10, data.Task.Name)
	document.Ln(8)
	document.SetFont("cjk", "", 11)
	pdfCenter(document, 8, "任务编号："+data.Task.TaskNo)
	pdfCenter(document, 8, "所属部门："+data.Task.DepartmentName)
	pdfCenter(document, 8, "生成时间："+time.Now().Format("2006-01-02 15:04:05"))

	document.AddPage()
	pdfSection(document, "一、风险总览")
	pdfKeyValue(document, "综合风险评分", fmt.Sprintf("%d / 100", riskScore(data.Task)))
	pdfKeyValue(document, "开源组件", fmt.Sprintf("%d", data.Task.ComponentCount))
	pdfKeyValue(document, "漏洞统计", fmt.Sprintf("总计 %d；严重 %d；高危 %d；中危 %d；低危 %d", data.Task.VulnTotal, data.Task.VulnCritical, data.Task.VulnHigh, data.Task.VulnMedium, data.Task.VulnLow))
	pdfKeyValue(document, "执行时间", formatReportTime(data.Task.StartedAt)+" 至 "+formatReportTime(data.Task.FinishedAt))
	pdfSection(document, "二、AI 执行摘要")
	if data.ExecutiveSummary == "" {
		data.ExecutiveSummary = "当前任务尚未生成 AI 全局摘要，请结合漏洞台账进行人工复核。"
	}
	pdfParagraph(document, data.ExecutiveSummary)

	highRisk := make([]model.TaskVulnerability, 0)
	strongLicenses := make([]model.TaskComponent, 0)
	for _, hit := range data.Vulnerabilities {
		if hit.Severity == "CRITICAL" || hit.Severity == "HIGH" {
			highRisk = append(highRisk, hit)
		}
	}
	for _, component := range data.Components {
		risk := component.LicenseRisk
		if risk == "" {
			risk = license.Classify(component.License)
		}
		if risk == license.StrongCopyleft {
			strongLicenses = append(strongLicenses, component)
		}
	}
	sort.Slice(highRisk, func(i, j int) bool { return highRisk[i].ID < highRisk[j].ID })
	pdfSection(document, "三、P0 / P1 高危漏洞与修复建议")
	if len(highRisk) == 0 {
		pdfParagraph(document, "本次扫描未发现严重或高危漏洞。")
	}
	for index, hit := range highRisk {
		if index >= 30 {
			pdfParagraph(document, fmt.Sprintf("其余 %d 项请查阅 Excel 漏洞整改台账。", len(highRisk)-index))
			break
		}
		document.SetFont("cjk", "", 11)
		document.MultiCell(0, 7, fmt.Sprintf("%s [%s]  %s %s", hit.Vulnerability.VulnID, hit.Severity, hit.Component.Name, hit.Component.Version), "", "", false)
		document.SetFont("cjk", "", 9)
		verdict := "尚未 AI 研判"
		if hit.LatestAI != nil {
			verdict = hit.LatestAI.RiskVerdict + "：" + hit.LatestAI.RemediationPlan
		}
		pdfParagraph(document, "修复版本："+emptyAs(hit.FixedVersion, "请查阅官方公告")+"；AI："+verdict)
		document.Ln(2)
	}
	pdfSection(document, "四、强传染性许可证预警")
	if len(strongLicenses) == 0 {
		pdfParagraph(document, "未识别到强传染性许可证组件。未知许可证仍需人工核查。")
	}
	for index, component := range strongLicenses {
		if index >= 40 {
			pdfParagraph(document, fmt.Sprintf("其余 %d 项请查阅 Excel 组件清单。", len(strongLicenses)-index))
			break
		}
		pdfParagraph(document, fmt.Sprintf("%s %s — %s（%s）", component.Name, component.Version, component.License, component.ManifestPath))
	}
	var output bytes.Buffer
	if err := document.Output(&output); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func pdfSection(document *fpdf.Fpdf, title string) {
	document.Ln(4)
	document.SetFont("cjk", "", 15)
	document.SetTextColor(22, 119, 255)
	document.MultiCell(0, 9, title, "", "", false)
	document.SetTextColor(30, 41, 59)
}

func pdfKeyValue(document *fpdf.Fpdf, key, value string) {
	document.SetFont("cjk", "", 10)
	document.MultiCell(0, 7, key+"："+value, "", "", false)
}

func pdfParagraph(document *fpdf.Fpdf, text string) {
	document.SetFont("cjk", "", 10)
	document.MultiCell(0, 7, text, "", "", false)
}

func pdfCenter(document *fpdf.Fpdf, height float64, text string) {
	document.MultiCell(0, height, text, "", "C", false)
}

func emptyAs(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
