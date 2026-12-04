package handler

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/agent"
	"scagent/backend/internal/middleware"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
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
	audit(c, h.db, p, "AI_ANALYZE", "ai_analysis", strconv.FormatInt(result.Analysis.ID, 10), gin.H{"task_id": task.ID, "task_vulnerability_id": hitID, "analysis_type": analysisType, "model_name": result.Analysis.ModelName, "risk_verdict": result.Analysis.RiskVerdict})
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
