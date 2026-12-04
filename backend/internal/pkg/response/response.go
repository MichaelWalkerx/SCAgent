package response

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	CodeOK               = 0
	CodeValidation       = 40001
	CodeInvalidUpload    = 40002
	CodeUnauthorized     = 40101
	CodePermissionDenied = 40301
	CodeDataScopeDenied  = 40302
	CodeNotFound         = 40401
	CodeConflict         = 40901
	CodeInternal         = 50001
	CodeUpstream         = 50201
)

type Envelope struct {
	Code      int         `json:"code"`
	Message   string      `json:"message"`
	RequestID string      `json:"request_id,omitempty"`
	Data      interface{} `json:"data,omitempty"`
}

type Page struct {
	Items    interface{} `json:"items"`
	Total    int64       `json:"total"`
	Page     int         `json:"page"`
	PageSize int         `json:"page_size"`
}

func requestID(c *gin.Context) string {
	if id := c.GetString("request_id"); id != "" {
		return id
	}
	return c.GetHeader("X-Request-ID")
}

func OK(c *gin.Context, data interface{}) {
	c.JSON(http.StatusOK, Envelope{Code: CodeOK, Message: "ok", RequestID: requestID(c), Data: data})
}

func Error(c *gin.Context, httpStatus, code int, message string, data interface{}) {
	c.AbortWithStatusJSON(httpStatus, Envelope{Code: code, Message: message, RequestID: requestID(c), Data: data})
}

func BadRequest(c *gin.Context, message string, data interface{}) {
	Error(c, http.StatusBadRequest, CodeValidation, message, data)
}

func Unauthorized(c *gin.Context, message string) {
	Error(c, http.StatusUnauthorized, CodeUnauthorized, message, nil)
}

func Forbidden(c *gin.Context, code int, message string) {
	Error(c, http.StatusForbidden, code, message, nil)
}

func NotFound(c *gin.Context, message string) {
	Error(c, http.StatusNotFound, CodeNotFound, message, nil)
}

func Conflict(c *gin.Context, message string) {
	Error(c, http.StatusConflict, CodeConflict, message, nil)
}

func Internal(c *gin.Context, message string) {
	Error(c, http.StatusInternalServerError, CodeInternal, message, nil)
}

func Upstream(c *gin.Context, message string) {
	Error(c, http.StatusBadGateway, CodeUpstream, message, nil)
}
