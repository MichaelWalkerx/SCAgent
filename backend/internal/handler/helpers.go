package handler

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"
	"scagent/backend/internal/middleware"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/repository"
	"scagent/backend/internal/service"
)

func principal(c *gin.Context) (*middleware.Principal, bool) {
	p, ok := middleware.CurrentPrincipal(c)
	if !ok {
		response.Unauthorized(c, "未登录")
	}
	return p, ok
}

func pathID(c *gin.Context, name string) (int64, bool) {
	id, err := strconv.ParseInt(c.Param(name), 10, 64)
	if err != nil || id < 1 {
		response.BadRequest(c, "无效的资源 ID", nil)
		return 0, false
	}
	return id, true
}

func pageParams(c *gin.Context) (int, int) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	return page, pageSize
}

func writeError(c *gin.Context, err error, notFoundMessage string) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		response.NotFound(c, notFoundMessage)
	case errors.Is(err, repository.ErrDataScopeDenied):
		response.Forbidden(c, response.CodeDataScopeDenied, "目标资源不在当前部门数据范围内")
	case isUniqueViolation(err):
		response.Conflict(c, "编码、用户名或邮箱已存在")
	default:
		slog.Error("request failed", "path", c.Request.URL.Path, "error", err)
		response.Internal(c, "服务器处理请求失败")
	}
	return true
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func audit(c *gin.Context, db *gorm.DB, p *middleware.Principal, action, resource, resourceID string, detail interface{}) {
	if err := service.WriteAudit(c.Request.Context(), db, &p.User.ID, p.User.Username, action, resource, resourceID, c.ClientIP(), detail); err != nil {
		slog.Error("write audit log", "action", action, "error", err)
	}
}

func required(value string) string { return strings.TrimSpace(value) }

func statusOK(c *gin.Context) { c.Status(http.StatusNoContent) }
