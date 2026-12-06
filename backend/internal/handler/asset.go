package handler

import (
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xuri/excelize/v2"
	"scagent/backend/internal/middleware"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/service"
)

type AssetHandler struct {
	search *service.AssetSearchService
}

func NewAssetHandler(search *service.AssetSearchService) *AssetHandler {
	return &AssetHandler{search: search}
}

func (h *AssetHandler) Search(c *gin.Context) {
	p, params, ok := assetSearchInput(c)
	if !ok {
		return
	}
	params.Page, params.PageSize = pageParams(c)
	result, err := h.search.Search(c.Request.Context(), p, params)
	if err != nil {
		writeAssetSearchError(c, err)
		return
	}
	response.OK(c, result)
}

func (h *AssetHandler) Export(c *gin.Context) {
	p, params, ok := assetSearchInput(c)
	if !ok {
		return
	}
	rows, stats, err := h.search.Find(c.Request.Context(), p, params)
	if err != nil {
		writeAssetSearchError(c, err)
		return
	}
	document, err := buildAssetSearchWorkbook(rows, stats)
	if err != nil {
		writeError(c, err, "")
		return
	}
	defer document.Close()
	buffer, err := document.WriteToBuffer()
	if err != nil {
		writeError(c, err, "")
		return
	}
	filename := "scagent-component-search-" + time.Now().UTC().Format("20060102-150405") + ".xlsx"
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	c.Data(http.StatusOK, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", buffer.Bytes())
}

func assetSearchInput(c *gin.Context) (*middleware.Principal, service.AssetSearchParams, bool) {
	p, ok := principal(c)
	if !ok {
		return nil, service.AssetSearchParams{}, false
	}
	params := service.AssetSearchParams{Keyword: required(c.Query("keyword")), Ecosystem: required(c.Query("ecosystem")), VersionPrefix: required(c.Query("version_prefix")), VersionRange: required(c.Query("version_range")), LatestOnly: true}
	if raw := required(c.Query("latest_only")); raw != "" {
		value, err := strconv.ParseBool(raw)
		if err != nil {
			response.BadRequest(c, "latest_only 必须是布尔值", nil)
			return nil, params, false
		}
		params.LatestOnly = value
	}
	if raw := required(c.Query("dept_id")); raw != "" {
		value, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || value < 1 {
			response.BadRequest(c, "dept_id 不合法", nil)
			return nil, params, false
		}
		params.DeptID = value
	}
	return p, params, true
}

func writeAssetSearchError(c *gin.Context, err error) {
	if errors.Is(err, service.ErrInvalidVersionRange) {
		response.BadRequest(c, "版本范围不合法，可使用 <2.17.1 或 >=1.2,<2.0", nil)
		return
	}
	writeError(c, err, "")
}

func buildAssetSearchWorkbook(rows []service.AssetComponentRow, stats service.AssetSearchStats) (*excelize.File, error) {
	document := excelize.NewFile()
	document.SetSheetName("Sheet1", "组件反查")
	headers := []string{"任务编号", "任务名称", "所属部门", "负责人", "生态", "组件", "版本", "PURL", "依赖类型", "依赖深度", "清单路径", "许可证", "许可证风险", "关联漏洞数", "最近扫描时间"}
	for index, header := range headers {
		cell, _ := excelize.CoordinatesToCellName(index+1, 1)
		document.SetCellValue("组件反查", cell, header)
	}
	for index, row := range rows {
		dependencyType := "传递依赖"
		if row.IsDirect {
			dependencyType = "直接依赖"
		}
		values := []interface{}{row.TaskNo, row.TaskName, row.DepartmentName, row.CreatorName, row.Ecosystem, row.ComponentName, row.Version, row.PURL, dependencyType, row.DependencyDepth, row.ManifestPath, row.License, row.LicenseRisk, row.VulnerabilityCount, row.LastScannedAt}
		for column, value := range values {
			cell, _ := excelize.CoordinatesToCellName(column+1, index+2)
			if err := document.SetCellValue("组件反查", cell, value); err != nil {
				return nil, err
			}
		}
	}
	document.SetColWidth("组件反查", "A", "A", 24)
	document.SetColWidth("组件反查", "B", "D", 22)
	document.SetColWidth("组件反查", "E", "G", 16)
	document.SetColWidth("组件反查", "H", "H", 55)
	document.SetColWidth("组件反查", "K", "K", 42)
	document.NewSheet("统计汇总")
	document.SetCellValue("统计汇总", "A1", "命中受影响任务数")
	document.SetCellValue("统计汇总", "B1", stats.AffectedTasks)
	document.SetCellValue("统计汇总", "A2", "涉及部门数")
	document.SetCellValue("统计汇总", "B2", stats.Departments)
	document.SetCellValue("统计汇总", "A4", "版本")
	document.SetCellValue("统计汇总", "B4", "命中数")
	for index, version := range stats.Versions {
		document.SetCellValue("统计汇总", fmt.Sprintf("A%d", index+5), version.Version)
		document.SetCellValue("统计汇总", fmt.Sprintf("B%d", index+5), version.Count)
	}
	document.SetColWidth("统计汇总", "A", "B", 24)
	return document, nil
}

func isSpreadsheetContentType(value string) bool {
	return strings.Contains(value, "spreadsheetml")
}
