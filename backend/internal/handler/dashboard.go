package handler

import (
	"fmt"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
)

type DashboardHandler struct {
	db    *gorm.DB
	tasks *TaskHandler
}

func NewDashboardHandler(db *gorm.DB, tasks *TaskHandler) *DashboardHandler {
	return &DashboardHandler{db: db, tasks: tasks}
}

func (h *DashboardHandler) Overview(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	visible := h.tasks.baseQuery(c, p)
	var totals struct {
		Tasks      int64 `json:"tasks"`
		Completed  int64 `json:"completed"`
		Running    int64 `json:"running"`
		Components int64 `json:"components"`
		Critical   int64 `json:"critical"`
		High       int64 `json:"high"`
		Medium     int64 `json:"medium"`
		Low        int64 `json:"low"`
	}
	if err := visible.Select("COUNT(*) AS tasks, COUNT(*) FILTER (WHERE status = 'COMPLETED') AS completed, COUNT(*) FILTER (WHERE status IN ('QUEUED','CLONING','EXTRACTING','PARSING','MATCHING','AI_ANALYZING')) AS running, COALESCE(SUM(component_count),0) AS components, COALESCE(SUM(vuln_critical),0) AS critical, COALESCE(SUM(vuln_high),0) AS high, COALESCE(SUM(vuln_medium),0) AS medium, COALESCE(SUM(vuln_low),0) AS low").Scan(&totals).Error; writeError(c, err, "") {
		return
	}
	visibleTasks := h.tasks.baseQuery(c, p).Select("scan_tasks.id")
	type languageCount struct {
		Ecosystem string `json:"ecosystem"`
		Count     int64  `json:"count"`
	}
	languages := []languageCount{}
	if err := h.db.WithContext(c.Request.Context()).Model(&model.TaskComponent{}).Select("ecosystem, COUNT(*) AS count").Where("task_id IN (?)", visibleTasks).Group("ecosystem").Order("count DESC").Scan(&languages).Error; writeError(c, err, "") {
		return
	}
	type highComponent struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		PURL      string `json:"purl"`
		Ecosystem string `json:"ecosystem"`
		Critical  int64  `json:"critical"`
		High      int64  `json:"high"`
		Total     int64  `json:"total"`
	}
	topComponents := []highComponent{}
	if err := h.db.WithContext(c.Request.Context()).Table("task_components").Select("task_components.name, task_components.version, task_components.purl, task_components.ecosystem, COUNT(*) FILTER (WHERE task_vulnerabilities.severity = 'CRITICAL') AS critical, COUNT(*) FILTER (WHERE task_vulnerabilities.severity = 'HIGH') AS high, COUNT(*) AS total").Joins("JOIN task_vulnerabilities ON task_vulnerabilities.component_id = task_components.id").Where("task_components.task_id IN (?) AND task_vulnerabilities.severity IN ('CRITICAL','HIGH')", h.tasks.baseQuery(c, p).Select("scan_tasks.id")).Group("task_components.purl, task_components.name, task_components.version, task_components.ecosystem").Order("critical DESC, high DESC, total DESC").Limit(10).Scan(&topComponents).Error; writeError(c, err, "") {
		return
	}
	type trendPoint struct {
		Date     string `json:"date"`
		Tasks    int64  `json:"tasks"`
		Vulns    int64  `json:"vulns"`
		Critical int64  `json:"critical"`
		High     int64  `json:"high"`
		Medium   int64  `json:"medium"`
		Low      int64  `json:"low"`
	}
	points := []trendPoint{}
	if err := h.tasks.baseQuery(c, p).Select("TO_CHAR(scan_tasks.created_at::date, 'YYYY-MM-DD') AS date, COUNT(*) AS tasks, COALESCE(SUM(scan_tasks.vuln_total),0) AS vulns, COALESCE(SUM(scan_tasks.vuln_critical),0) AS critical, COALESCE(SUM(scan_tasks.vuln_high),0) AS high, COALESCE(SUM(scan_tasks.vuln_medium),0) AS medium, COALESCE(SUM(scan_tasks.vuln_low),0) AS low").Where("scan_tasks.created_at >= CURRENT_DATE - INTERVAL '29 days'").Group("scan_tasks.created_at::date").Order("date").Scan(&points).Error; writeError(c, err, "") {
		return
	}
	byDate := map[string]trendPoint{}
	for _, point := range points {
		byDate[point.Date] = point
	}
	trend := make([]trendPoint, 0, 30)
	for offset := 29; offset >= 0; offset-- {
		date := time.Now().UTC().AddDate(0, 0, -offset).Format("2006-01-02")
		point := byDate[date]
		point.Date = date
		trend = append(trend, point)
	}
	recent := make([]taskView, 0)
	if err := h.tasks.baseQuery(c, p).Select("scan_tasks.*, users.display_name AS creator_name, departments.name AS department_name").Joins("JOIN users ON users.id = scan_tasks.created_by").Joins("JOIN departments ON departments.id = scan_tasks.dept_id").Order("scan_tasks.created_at DESC").Limit(5).Scan(&recent).Error; writeError(c, err, "") {
		return
	}
	response.OK(c, gin.H{"totals": totals, "severity": gin.H{"CRITICAL": totals.Critical, "HIGH": totals.High, "MEDIUM": totals.Medium, "LOW": totals.Low}, "languages": languages, "top_components": topComponents, "trend": trend, "recent_tasks": recent, "generated_at": time.Now().UTC(), "scope": fmt.Sprintf("%s / %s", p.User.Department.Name, p.DataScope)})
}
