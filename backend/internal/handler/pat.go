package handler

import (
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"scagent/backend/internal/model"
	tokenauth "scagent/backend/internal/pkg/auth"
	"scagent/backend/internal/pkg/response"
)

func (h *AuthHandler) ListTokens(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	var tokens []model.APIToken
	if err := h.db.WithContext(c.Request.Context()).Where("user_id = ?", p.User.ID).Order("created_at DESC, id DESC").Limit(200).Find(&tokens).Error; writeError(c, err, "") {
		return
	}
	response.OK(c, tokens)
}

func (h *AuthHandler) CreateToken(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	var input struct {
		Name      string     `json:"name"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "请求格式不正确", nil)
		return
	}
	input.Name = required(input.Name)
	if input.Name == "" || len(input.Name) > 128 || input.ExpiresAt != nil && !input.ExpiresAt.After(time.Now().UTC()) {
		response.BadRequest(c, "令牌名称不能为空，过期时间必须晚于当前时间", nil)
		return
	}
	raw, prefix, hash, err := tokenauth.GeneratePersonalAccessToken()
	if err != nil {
		writeError(c, err, "")
		return
	}
	token := model.APIToken{UserID: p.User.ID, Name: input.Name, TokenPrefix: prefix, TokenHash: hash, ExpiresAt: input.ExpiresAt}
	if err := h.db.WithContext(c.Request.Context()).Create(&token).Error; writeError(c, err, "") {
		return
	}
	audit(c, h.db, p, "PAT_CREATE", "api_token", strconv.FormatInt(token.ID, 10), gin.H{"name": token.Name, "prefix": token.TokenPrefix, "expires_at": token.ExpiresAt})
	response.OK(c, gin.H{"token": raw, "token_info": token})
}

func (h *AuthHandler) RevokeToken(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	now := time.Now().UTC()
	result := h.db.WithContext(c.Request.Context()).Model(&model.APIToken{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL", id, p.User.ID).Update("revoked_at", now)
	if result.Error != nil {
		writeError(c, result.Error, "")
		return
	}
	if result.RowsAffected == 0 {
		response.NotFound(c, "个人访问令牌不存在或已吊销")
		return
	}
	audit(c, h.db, p, "PAT_REVOKE", "api_token", strconv.FormatInt(id, 10), nil)
	response.OK(c, gin.H{"revoked": true})
}
