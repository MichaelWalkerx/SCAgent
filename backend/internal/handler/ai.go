package handler

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/agent"
	"scagent/backend/internal/middleware"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/repository"
	"scagent/backend/internal/service"
)

type AIHandler struct {
	db      *gorm.DB
	tasks   *TaskHandler
	engine  *agent.Engine
	git     *service.GitClient
	workDir string
}

func NewAIHandler(db *gorm.DB, tasks *TaskHandler, engine *agent.Engine, git *service.GitClient, workDir string) *AIHandler {
	return &AIHandler{db: db, tasks: tasks, engine: engine, git: git, workDir: workDir}
}

func (h *AIHandler) AnalyzeVulnerability(c *gin.Context) {
	id, ok := pathID(c, "task_vuln_id")
	if !ok {
		return
	}
	var hit model.TaskVulnerability
	if err := h.db.WithContext(c.Request.Context()).First(&hit, id).Error; writeError(c, err, "漏洞命中记录不存在") {
		return
	}
	p, task, ok := h.tasks.load(c, hit.TaskID)
	if !ok {
		return
	}
	h.analyze(c, p, &task.ScanTask, "VULN_TRIAGE", id)
}

func (h *AIHandler) AnalyzeTaskSummary(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	p, task, ok := h.tasks.load(c, id)
	if !ok {
		return
	}
	h.analyze(c, p, &task.ScanTask, "TASK_SUMMARY", 0)
}

func (h *AIHandler) analyze(c *gin.Context, p *middleware.Principal, task *model.ScanTask, analysisType string, hitID int64) {
	userID := p.User.ID
	workDir, cleanup, err := service.MaterializeWorkspace(c.Request.Context(), h.db, h.git, task, h.workDir)
	if err != nil {
		response.Upstream(c, "无法重建原扫描版本的只读分析工作区")
		return
	}
	defer cleanup()
	stream := c.Query("stream") == "true"
	var emit agent.EventFunc
	if stream {
		flusher, ok := c.Writer.(http.Flusher)
		if !ok {
			response.Internal(c, "当前服务不支持 SSE")
			return
		}
		c.Header("Content-Type", "text/event-stream; charset=utf-8")
		c.Header("Cache-Control", "no-cache")
		c.Header("X-Accel-Buffering", "no")
		c.Status(http.StatusOK)
		flusher.Flush()
		emit = func(event agent.Event) {
			_ = writeSSE(c, event.Type, event)
			flusher.Flush()
		}
		emit(agent.Event{Type: "start", Message: "正在基于原扫描版本进行只读可达性初筛"})
	}
	var result *agent.AnalysisResult
	if analysisType == "TASK_SUMMARY" {
		result, err = h.engine.AnalyzeTaskSummary(c.Request.Context(), task.ID, workDir, &userID, emit)
	} else {
		result, err = h.engine.AnalyzeVulnerability(c.Request.Context(), hitID, workDir, &userID, emit)
	}
	if err != nil {
		if stream {
			_ = writeSSE(c, "error", gin.H{"message": "AI 分析失败，请检查模型配置与网络", "error": err.Error()})
			return
		}
		response.Upstream(c, "AI 分析失败，请检查模型配置与网络")
		return
	}
	audit(c, h.db, p, "AI_ANALYZE", "ai_analysis", strconv.FormatInt(result.Analysis.ID, 10), gin.H{"task_id": task.ID, "task_vulnerability_id": hitID, "analysis_type": analysisType, "model_name": result.Analysis.ModelName, "risk_verdict": result.Analysis.RiskVerdict, "cache_hit": result.Analysis.CacheHit})
	if stream {
		_ = writeSSE(c, "result", result)
		return
	}
	response.OK(c, result)
}

func (h *AIHandler) List(c *gin.Context) {
	taskID, ok := pathID(c, "id")
	if !ok {
		return
	}
	if _, _, ok := h.tasks.load(c, taskID); !ok {
		return
	}
	page, pageSize := pageParams(c)
	query := h.db.WithContext(c.Request.Context()).Model(&model.AIAnalysis{}).Where("task_id = ?", taskID)
	if analysisType := required(c.Query("analysis_type")); analysisType != "" {
		query = query.Where("analysis_type = ?", analysisType)
	}
	if hitID, err := strconv.ParseInt(c.Query("task_vulnerability_id"), 10, 64); err == nil && hitID > 0 {
		query = query.Where("task_vulnerability_id = ?", hitID)
	}
	var total int64
	if err := query.Count(&total).Error; writeError(c, err, "") {
		return
	}
	items := make([]model.AIAnalysis, 0)
	if err := query.Order("created_at DESC, id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items).Error; writeError(c, err, "") {
		return
	}
	response.OK(c, response.Page{Items: items, Total: total, Page: page, PageSize: pageSize})
}

type aiUsageDBRow struct {
	UsageDate        time.Time `gorm:"column:usage_date"`
	DeptID           int64     `gorm:"column:dept_id"`
	DepartmentName   string    `gorm:"column:department_name"`
	Analyses         int64     `gorm:"column:analyses"`
	Cached           int64     `gorm:"column:cached"`
	PromptTokens     int64     `gorm:"column:prompt_tokens"`
	CompletionTokens int64     `gorm:"column:completion_tokens"`
}

type AIUsageRow struct {
	Date             string  `json:"date"`
	DeptID           int64   `json:"dept_id"`
	DepartmentName   string  `json:"department_name"`
	Analyses         int64   `json:"analyses"`
	Cached           int64   `json:"cached"`
	CacheHitRate     float64 `json:"cache_hit_rate"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
}

func (h *AIHandler) Usage(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	days, err := strconv.Atoi(c.DefaultQuery("days", "30"))
	if err != nil || days < 1 || days > 365 {
		response.BadRequest(c, "days 必须在 1–365 之间", nil)
		return
	}
	since := time.Now().UTC().AddDate(0, 0, -days).Truncate(24 * time.Hour)
	query := h.db.WithContext(c.Request.Context()).Table("ai_analyses").
		Joins("JOIN scan_tasks ON scan_tasks.id = ai_analyses.task_id").
		Joins("JOIN departments ON departments.id = scan_tasks.dept_id").
		Where("ai_analyses.created_at >= ?", since)
	query = repository.ApplyDataScope(query, p, "scan_tasks.dept_id", "scan_tasks.created_by")
	var rows []aiUsageDBRow
	if err := query.Select(`DATE(ai_analyses.created_at) AS usage_date, scan_tasks.dept_id,
		departments.name AS department_name, COUNT(*) AS analyses,
		COALESCE(SUM(CASE WHEN ai_analyses.cache_hit THEN 1 ELSE 0 END), 0) AS cached,
		COALESCE(SUM(ai_analyses.prompt_tokens), 0) AS prompt_tokens,
		COALESCE(SUM(ai_analyses.completion_tokens), 0) AS completion_tokens`).
		Group("DATE(ai_analyses.created_at), scan_tasks.dept_id, departments.name").
		Order("usage_date ASC, scan_tasks.dept_id ASC").Scan(&rows).Error; writeError(c, err, "") {
		return
	}
	items := make([]AIUsageRow, 0, len(rows))
	var analyses, cached, promptTokens, completionTokens int64
	for _, row := range rows {
		rate := float64(0)
		if row.Analyses > 0 {
			rate = float64(row.Cached) / float64(row.Analyses)
		}
		items = append(items, AIUsageRow{Date: row.UsageDate.Format("2006-01-02"), DeptID: row.DeptID, DepartmentName: row.DepartmentName, Analyses: row.Analyses, Cached: row.Cached, CacheHitRate: rate, PromptTokens: row.PromptTokens, CompletionTokens: row.CompletionTokens})
		analyses += row.Analyses
		cached += row.Cached
		promptTokens += row.PromptTokens
		completionTokens += row.CompletionTokens
	}
	totalRate := float64(0)
	if analyses > 0 {
		totalRate = float64(cached) / float64(analyses)
	}
	response.OK(c, gin.H{"days": days, "items": items, "totals": gin.H{"analyses": analyses, "cached": cached, "cache_hit_rate": totalRate, "prompt_tokens": promptTokens, "completion_tokens": completionTokens}})
}
