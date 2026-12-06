package handler

import (
	"errors"
	"mime"
	"net/http"
	"sort"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/service"
)

type ReportHandler struct {
	db        *gorm.DB
	tasks     *TaskHandler
	generator *service.ReportGenerator
}

func NewReportHandler(db *gorm.DB, tasks *TaskHandler, generator *service.ReportGenerator) *ReportHandler {
	return &ReportHandler{db: db, tasks: tasks, generator: generator}
}

func (h *ReportHandler) Excel(c *gin.Context) {
	data, ok := h.loadReport(c)
	if !ok {
		return
	}
	content, err := h.generator.Excel(data)
	if err != nil {
		writeError(c, err, "")
		return
	}
	filename := data.Task.TaskNo + "-commercial-report.xlsx"
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	c.Data(http.StatusOK, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", content)
}

func (h *ReportHandler) PDF(c *gin.Context) {
	data, ok := h.loadReport(c)
	if !ok {
		return
	}
	content, err := h.generator.PDF(data, "")
	if errors.Is(err, service.ErrCJKFontUnavailable) {
		response.Error(c, http.StatusServiceUnavailable, response.CodeUpstream, "PDF 报告需要配置中文字体，请设置 SCAGENT_PDF_FONT_PATH", nil)
		return
	}
	if err != nil {
		writeError(c, err, "")
		return
	}
	filename := data.Task.TaskNo + "-commercial-report.pdf"
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	c.Data(http.StatusOK, "application/pdf", content)
}

func (h *ReportHandler) loadReport(c *gin.Context) (service.ReportData, bool) {
	id, ok := pathID(c, "id")
	if !ok {
		return service.ReportData{}, false
	}
	_, task, ok := h.tasks.load(c, id)
	if !ok {
		return service.ReportData{}, false
	}
	data := service.ReportData{Task: service.ReportTask{ID: task.ID, TaskNo: task.TaskNo, Name: task.Name, DepartmentName: task.DepartmentName, CreatorName: task.CreatorName, Status: task.Status, ComponentCount: task.ComponentCount, VulnTotal: task.VulnTotal, VulnCritical: task.VulnCritical, VulnHigh: task.VulnHigh, VulnMedium: task.VulnMedium, VulnLow: task.VulnLow, StartedAt: task.StartedAt, FinishedAt: task.FinishedAt}}
	if err := h.db.WithContext(c.Request.Context()).Where("task_id = ?", id).Order("ecosystem, name, version, id").Find(&data.Components).Error; writeError(c, err, "") {
		return service.ReportData{}, false
	}
	if err := h.db.WithContext(c.Request.Context()).Preload("Component").Preload("Vulnerability").Where("task_id = ?", id).Order("CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END, id").Find(&data.Vulnerabilities).Error; writeError(c, err, "") {
		return service.ReportData{}, false
	}
	if len(data.Vulnerabilities) > 0 {
		ids := make([]int64, len(data.Vulnerabilities))
		for index := range data.Vulnerabilities {
			ids[index] = data.Vulnerabilities[index].ID
		}
		var analyses []model.AIAnalysis
		if err := h.db.WithContext(c.Request.Context()).Where("task_vulnerability_id IN ?", ids).Order("created_at DESC, id DESC").Find(&analyses).Error; writeError(c, err, "") {
			return service.ReportData{}, false
		}
		latest := map[int64]*model.AIAnalysis{}
		for index := range analyses {
			if analyses[index].TaskVulnerabilityID != nil {
				id := *analyses[index].TaskVulnerabilityID
				if _, found := latest[id]; !found {
					latest[id] = &analyses[index]
				}
			}
		}
		var assigneeIDs []int64
		for index := range data.Vulnerabilities {
			data.Vulnerabilities[index].LatestAI = latest[data.Vulnerabilities[index].ID]
			if data.Vulnerabilities[index].AssigneeID != nil {
				assigneeIDs = append(assigneeIDs, *data.Vulnerabilities[index].AssigneeID)
			}
		}
		assignees, err := h.assigneeNames(c, assigneeIDs)
		if err != nil {
			writeError(c, err, "")
			return service.ReportData{}, false
		}
		for index := range data.Vulnerabilities {
			if data.Vulnerabilities[index].AssigneeID != nil {
				data.Vulnerabilities[index].AssigneeName = assignees[*data.Vulnerabilities[index].AssigneeID]
			}
		}
		sort.SliceStable(data.Vulnerabilities, func(i, j int) bool { return data.Vulnerabilities[i].ID < data.Vulnerabilities[j].ID })
	}
	var summary model.AIAnalysis
	if err := h.db.WithContext(c.Request.Context()).Where("task_id = ? AND analysis_type = 'TASK_SUMMARY'", id).Order("created_at DESC, id DESC").First(&summary).Error; err == nil {
		data.ExecutiveSummary = summary.Summary + "\n\n" + summary.RemediationPlan
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		writeError(c, err, "")
		return service.ReportData{}, false
	}
	return data, true
}

func (h *ReportHandler) assigneeNames(c *gin.Context, ids []int64) (map[int64]string, error) {
	result := map[int64]string{}
	if len(ids) == 0 {
		return result, nil
	}
	var users []model.User
	if err := h.db.WithContext(c.Request.Context()).Select("id, display_name").Where("id IN ?", ids).Find(&users).Error; err != nil {
		return nil, err
	}
	for _, user := range users {
		result[user.ID] = user.DisplayName
	}
	return result, nil
}
