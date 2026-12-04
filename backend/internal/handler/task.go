package handler

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/middleware"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/repository"
	"scagent/backend/internal/scanner/worker"
)

type TaskHandler struct {
	db          *gorm.DB
	pool        *worker.Pool
	events      *worker.EventBus
	uploadDir   string
	maxUploadMB int
}

func NewTaskHandler(db *gorm.DB, pool *worker.Pool, events *worker.EventBus, uploadDir string, maxUploadMB int) *TaskHandler {
	return &TaskHandler{db: db, pool: pool, events: events, uploadDir: uploadDir, maxUploadMB: maxUploadMB}
}

type taskView struct {
	model.ScanTask
	CreatorName           string         `json:"creator_name"`
	DepartmentName        string         `json:"department_name"`
	EcosystemDistribution map[string]int `json:"ecosystem_distribution,omitempty" gorm:"-"`
}

func (h *TaskHandler) baseQuery(c *gin.Context, p *middleware.Principal) *gorm.DB {
	query := h.db.WithContext(c.Request.Context()).Table("scan_tasks").Where("scan_tasks.deleted_at IS NULL")
	return repository.ApplyDataScope(query, p, "scan_tasks.dept_id", "scan_tasks.created_by")
}

func (h *TaskHandler) List(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	page, pageSize := pageParams(c)
	query := h.baseQuery(c, p)
	if status := required(c.Query("status")); status != "" {
		query = query.Where("scan_tasks.status = ?", status)
	}
	if sourceType := required(c.Query("source_type")); sourceType != "" {
		query = query.Where("scan_tasks.source_type = ?", sourceType)
	}
	if deptID, err := strconv.ParseInt(c.Query("dept_id"), 10, 64); err == nil && deptID > 0 {
		query = query.Where("scan_tasks.dept_id = ?", deptID)
	}
	if keyword := required(c.Query("keyword")); keyword != "" {
		like := "%" + keyword + "%"
		query = query.Where("scan_tasks.name ILIKE ? OR scan_tasks.task_no ILIKE ?", like, like)
	}
	var total int64
	if err := query.Count(&total).Error; writeError(c, err, "") {
		return
	}
	items := make([]taskView, 0)
	if err := query.Select("scan_tasks.*, users.display_name AS creator_name, departments.name AS department_name").Joins("JOIN users ON users.id = scan_tasks.created_by").Joins("JOIN departments ON departments.id = scan_tasks.dept_id").Order("scan_tasks.created_at DESC, scan_tasks.id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Scan(&items).Error; writeError(c, err, "") {
		return
	}
	response.OK(c, response.Page{Items: items, Total: total, Page: page, PageSize: pageSize})
}

func (h *TaskHandler) load(c *gin.Context, id int64) (*middleware.Principal, *taskView, bool) {
	p, ok := principal(c)
	if !ok {
		return nil, nil, false
	}
	var task taskView
	result := h.db.WithContext(c.Request.Context()).Table("scan_tasks").Where("scan_tasks.deleted_at IS NULL").Select("scan_tasks.*, users.display_name AS creator_name, departments.name AS department_name").Joins("JOIN users ON users.id = scan_tasks.created_by").Joins("JOIN departments ON departments.id = scan_tasks.dept_id").Where("scan_tasks.id = ?", id).Take(&task)
	if result.Error != nil {
		writeError(c, result.Error, "扫描任务不存在")
		return nil, nil, false
	}
	if err := repository.CheckAccess(c.Request.Context(), h.db, p, repository.OwnedResource{ID: task.ID, DeptID: task.DeptID, CreatedBy: task.CreatedBy}); writeError(c, err, "") {
		return nil, nil, false
	}
	return p, &task, true
}

func (h *TaskHandler) Detail(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	_, task, ok := h.load(c, id)
	if !ok {
		return
	}
	var counts []struct {
		Ecosystem string
		Count     int
	}
	if err := h.db.WithContext(c.Request.Context()).Model(&model.TaskComponent{}).Select("ecosystem, COUNT(*) AS count").Where("task_id = ?", id).Group("ecosystem").Scan(&counts).Error; writeError(c, err, "") {
		return
	}
	task.EcosystemDistribution = map[string]int{}
	for _, count := range counts {
		task.EcosystemDistribution[count.Ecosystem] = count.Count
	}
	response.OK(c, task)
}

func (h *TaskHandler) Start(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	p, task, ok := h.load(c, id)
	if !ok {
		return
	}
	if err := h.pool.Enqueue(c.Request.Context(), id); err != nil {
		writeTaskControlError(c, err)
		return
	}
	audit(c, h.db, p, "TASK_START", "task", strconv.FormatInt(id, 10), map[string]interface{}{"task_no": task.TaskNo})
	response.OK(c, gin.H{"id": id, "status": "QUEUED"})
}

func (h *TaskHandler) Cancel(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	p, _, ok := h.load(c, id)
	if !ok {
		return
	}
	if err := h.pool.Cancel(c.Request.Context(), id); err != nil {
		writeTaskControlError(c, err)
		return
	}
	audit(c, h.db, p, "TASK_CANCEL", "task", strconv.FormatInt(id, 10), nil)
	response.OK(c, gin.H{"id": id, "status": "CANCELLED"})
}

func (h *TaskHandler) Delete(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	p, task, ok := h.load(c, id)
	if !ok {
		return
	}
	if task.Status == "QUEUED" || task.Status == "CLONING" || task.Status == "EXTRACTING" || task.Status == "PARSING" || task.Status == "MATCHING" || task.Status == "AI_ANALYZING" {
		response.Conflict(c, "运行中的任务请先取消，再删除")
		return
	}
	result := h.db.WithContext(c.Request.Context()).Unscoped().Delete(&model.ScanTask{}, id)
	if result.Error != nil {
		writeError(c, result.Error, "任务不存在")
		return
	}
	if result.RowsAffected == 0 {
		response.NotFound(c, "任务不存在")
		return
	}
	if task.UploadFilePath != "" {
		relative, err := filepath.Rel(h.uploadDir, task.UploadFilePath)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
			_ = os.Remove(task.UploadFilePath)
		}
	}
	audit(c, h.db, p, "TASK_DELETE", "task", strconv.FormatInt(id, 10), map[string]interface{}{"task_no": task.TaskNo})
	response.OK(c, gin.H{"deleted": true})
}

func (h *TaskHandler) Logs(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	_, _, ok = h.load(c, id)
	if !ok {
		return
	}
	query := h.db.WithContext(c.Request.Context()).Where("task_id = ?", id)
	if level := required(c.Query("level")); level != "" {
		query = query.Where("level = ?", level)
	}
	logs := make([]model.ScanTaskLog, 0)
	if err := query.Order("id ASC").Limit(2000).Find(&logs).Error; writeError(c, err, "") {
		return
	}
	response.OK(c, logs)
}

func (h *TaskHandler) SBOM(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	_, task, ok := h.load(c, id)
	if !ok {
		return
	}
	if len(task.SBOMCycloneDX) == 0 || string(task.SBOMCycloneDX) == "null" {
		response.NotFound(c, "任务尚未生成 SBOM，请先完成扫描")
		return
	}
	c.Header("Content-Type", "application/json; charset=utf-8")
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": task.TaskNo + "-cyclonedx-1.7.json"}))
	c.Data(http.StatusOK, "application/json; charset=utf-8", task.SBOMCycloneDX)
}

func (h *TaskHandler) Events(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	_, task, ok := h.load(c, id)
	if !ok {
		return
	}
	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		response.Internal(c, "当前服务不支持 SSE")
		return
	}
	c.Header("Content-Type", "text/event-stream; charset=utf-8")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")
	c.Writer.WriteHeader(http.StatusOK)
	if err := writeSSE(c, "snapshot", task); err != nil {
		return
	}
	flusher.Flush()
	events, unsubscribe := h.events.Subscribe(id)
	defer unsubscribe()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-c.Request.Context().Done():
			return
		case <-heartbeat.C:
			if _, err := fmt.Fprint(c.Writer, ": keep-alive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case event, open := <-events:
			if !open {
				return
			}
			eventName := "progress"
			if event.Status == "COMPLETED" {
				eventName = "completed"
			} else if event.Status == "FAILED" || event.Status == "CANCELLED" {
				eventName = "finished"
			}
			if err := writeSSE(c, eventName, event); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeSSE(c *gin.Context, eventName string, payload interface{}) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.Writer, "event: %s\ndata: %s\n\n", eventName, data)
	return err
}
