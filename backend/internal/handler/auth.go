package handler

import (
	"errors"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"scagent/backend/internal/middleware"
	tokenauth "scagent/backend/internal/pkg/auth"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/service"
)

type AuthHandler struct {
	db         *gorm.DB
	tokens     *tokenauth.TokenManager
	identities *service.IdentityService
}

func NewAuthHandler(db *gorm.DB, tokens *tokenauth.TokenManager) *AuthHandler {
	return &AuthHandler{db: db, tokens: tokens, identities: service.NewIdentityService(db)}
}

type loginRequest struct {
	Identifier string `json:"identifier"`
	Username   string `json:"username"`
	Password   string `json:"password" binding:"required"`
}

func (h *AuthHandler) Login(c *gin.Context) {
	var input loginRequest
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "请输入账号和密码", nil)
		return
	}
	identifier := required(input.Identifier)
	if identifier == "" {
		identifier = required(input.Username)
	}
	if identifier == "" || len(input.Password) > 72 {
		response.BadRequest(c, "账号不能为空，密码不能超过 72 字节", nil)
		return
	}
	user, err := h.identities.LoadByIdentifier(c.Request.Context(), identifier)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		writeError(c, err, "用户不存在")
		return
	}
	passwordHash := "$2a$10$7EqJtq98hPqEX7fNZaFWoO5U8Kf3sK1mOB7fI6tzpXKqX6hXH9S"
	if err == nil {
		passwordHash = user.PasswordHash
	}
	if bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(input.Password)) != nil || err != nil || user.Status != 1 {
		response.Unauthorized(c, "账号或密码错误，或账号已被禁用")
		return
	}
	pair, err := h.tokens.GeneratePair(user.ID)
	if err != nil {
		writeError(c, err, "")
		return
	}
	now := time.Now()
	if err := h.db.WithContext(c.Request.Context()).Model(user).Update("last_login_at", now).Error; err != nil {
		writeError(c, err, "")
		return
	}
	p := middleware.NewPrincipal(user)
	audit(c, h.db, p, "LOGIN", "auth", "", map[string]interface{}{"identifier": identifier})
	response.OK(c, gin.H{"tokens": pair, "access_token": pair.AccessToken, "refresh_token": pair.RefreshToken, "token_type": pair.TokenType, "expires_in": pair.ExpiresIn, "user": service.BuildUserView(user)})
}

func (h *AuthHandler) Refresh(c *gin.Context) {
	var input struct {
		RefreshToken string `json:"refresh_token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "refresh_token 不能为空", nil)
		return
	}
	claims, err := h.tokens.Validate(strings.TrimSpace(input.RefreshToken), tokenauth.RefreshToken)
	if err != nil {
		response.Unauthorized(c, "Refresh Token 无效或已过期")
		return
	}
	user, err := h.identities.LoadByID(c.Request.Context(), claims.UserID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			response.Unauthorized(c, "用户不存在")
		} else {
			writeError(c, err, "")
		}
		return
	}
	if user.Status != 1 {
		response.Unauthorized(c, "用户已被禁用")
		return
	}
	pair, err := h.tokens.GeneratePair(user.ID)
	if err != nil {
		writeError(c, err, "")
		return
	}
	response.OK(c, pair)
}

func (h *AuthHandler) Me(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	response.OK(c, service.BuildUserView(&p.User))
}

func (h *AuthHandler) Logout(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	audit(c, h.db, p, "LOGOUT", "auth", "", nil)
	response.OK(c, gin.H{"logged_out": true})
}

func (h *AuthHandler) ChangePassword(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	var input struct {
		OldPassword string `json:"old_password" binding:"required"`
		NewPassword string `json:"new_password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "旧密码和新密码不能为空", nil)
		return
	}
	if len(input.NewPassword) < 8 || len(input.NewPassword) > 72 {
		response.BadRequest(c, "新密码长度须为 8–72 字节", nil)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(p.User.PasswordHash), []byte(input.OldPassword)) != nil {
		response.BadRequest(c, "旧密码不正确", nil)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(input.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeError(c, err, "")
		return
	}
	if err := h.db.WithContext(c.Request.Context()).Model(&p.User).Update("password_hash", string(hash)).Error; err != nil {
		writeError(c, err, "")
		return
	}
	audit(c, h.db, p, "PASSWORD_CHANGE", "user", "", nil)
	response.OK(c, gin.H{"changed": true})
}
