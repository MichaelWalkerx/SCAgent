package handler

import (
	"errors"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/service"
)

type AutoPRHandler struct {
	db      *gorm.DB
	tasks   *TaskHandler
	service *service.AutoPRService
}

func NewAutoPRHandler(db *gorm.DB, tasks *TaskHandler, service *service.AutoPRService) *AutoPRHandler {
	return &AutoPRHandler{db: db, tasks: tasks, service: service}
}

func (h *AutoPRHandler) Create(c *gin.Context) {
	id, ok := pathID(c, "task_vuln_id")
	if !ok {
		return
	}
	var hit model.TaskVulnerability
	if err := h.db.WithContext(c.Request.Context()).First(&hit, id).Error; writeError(c, err, "漏洞命中记录不存在") {
		return
	}
	p, _, ok := h.tasks.load(c, hit.TaskID)
	if !ok {
		return
	}
	prURL, branch, err := h.service.Create(c.Request.Context(), id)
	if errors.Is(err, service.ErrAutoPRPrecondition) {
		response.BadRequest(c, err.Error(), nil)
		return
	}
	if err != nil {
		writeError(c, err, "")
		return
	}
	audit(c, h.db, p, "AUTO_FIX_PR", "task_vulnerability", strconv.FormatInt(id, 10), gin.H{"branch": branch, "url": prURL})
	response.OK(c, gin.H{"id": id, "fix_pr_url": prURL, "branch": branch})
}
