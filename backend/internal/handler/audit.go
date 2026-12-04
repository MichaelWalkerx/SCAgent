package handler

import (
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
)

type AuditHandler struct{ db *gorm.DB }

func NewAuditHandler(db *gorm.DB) *AuditHandler { return &AuditHandler{db: db} }

func (h *AuditHandler) List(c *gin.Context) {
	page, pageSize := pageParams(c)
	query := h.db.WithContext(c.Request.Context()).Model(&model.AuditLog{})
	if userID, err := strconv.ParseInt(c.Query("user_id"), 10, 64); err == nil && userID > 0 {
		query = query.Where("user_id = ?", userID)
	}
	if action := required(c.Query("action")); action != "" {
		query = query.Where("action = ?", action)
	}
	if resource := required(c.Query("resource")); resource != "" {
		query = query.Where("resource = ?", resource)
	}
	if keyword := required(c.Query("keyword")); keyword != "" {
		like := "%" + keyword + "%"
		query = query.Where("username ILIKE ? OR resource_id ILIKE ?", like, like)
	}
	if from := required(c.Query("from")); from != "" {
		query = query.Where("created_at >= ?", from)
	}
	if to := required(c.Query("to")); to != "" {
		query = query.Where("created_at <= ?", to)
	}
	var total int64
	if err := query.Count(&total).Error; writeError(c, err, "") {
		return
	}
	var items []model.AuditLog
	if err := query.Order("created_at DESC, id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items).Error; writeError(c, err, "") {
		return
	}
	if items == nil {
		items = []model.AuditLog{}
	}
	response.OK(c, response.Page{Items: items, Total: total, Page: page, PageSize: pageSize})
}
