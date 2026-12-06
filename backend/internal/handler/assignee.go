package handler

import (
	"strconv"

	"github.com/gin-gonic/gin"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
)

func (h *UserHandler) AssigneeOptions(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	query := h.db.WithContext(c.Request.Context()).Model(&model.User{}).Select("id, dept_id, username, display_name").Where("status = 1")
	switch p.DataScope {
	case "ALL":
	case "DEPT_AND_CHILD":
		prefix := p.User.Department.Ancestors + "," + strconv.FormatInt(p.User.DeptID, 10) + ",%"
		query = query.Where("dept_id IN (SELECT id FROM departments WHERE deleted_at IS NULL AND (id = ? OR ancestors LIKE ?))", p.User.DeptID, prefix)
	case "DEPT_ONLY":
		query = query.Where("dept_id = ?", p.User.DeptID)
	default:
		query = query.Where("id = ?", p.User.ID)
	}
	var users []model.User
	if err := query.Order("display_name, username").Limit(1000).Find(&users).Error; writeError(c, err, "") {
		return
	}
	response.OK(c, users)
}
