package handler

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/middleware"
	"scagent/backend/internal/model"
	secretcrypto "scagent/backend/internal/pkg/crypto"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/repository"
	"scagent/backend/internal/service"
)

type WebhookHandler struct {
	db        *gorm.DB
	masterKey string
	notifier  *service.Notifier
}

func NewWebhookHandler(db *gorm.DB, masterKey string, notifier *service.Notifier) *WebhookHandler {
	return &WebhookHandler{db: db, masterKey: masterKey, notifier: notifier}
}

type webhookInput struct {
	Name          string   `json:"name"`
	DeptID        *int64   `json:"dept_id"`
	ChannelType   string   `json:"channel_type"`
	URL           string   `json:"url"`
	Secret        string   `json:"secret"`
	TriggerEvents []string `json:"trigger_events"`
	Enabled       bool     `json:"enabled"`
}

type webhookView struct {
	model.WebhookConfig
	URLPreview string `json:"url_preview"`
}

func makeWebhookView(config model.WebhookConfig) webhookView {
	config.HasSecret = config.SecretEncrypted != ""
	return webhookView{WebhookConfig: config, URLPreview: "***"}
}

func validateWebhookInput(input *webhookInput) bool {
	input.Name = required(input.Name)
	input.ChannelType = strings.ToUpper(required(input.ChannelType))
	if input.Name == "" || len(input.Name) > 128 || !map[string]bool{"FEISHU": true, "WECOM": true, "DINGTALK": true, "GENERIC": true}[input.ChannelType] || len(input.TriggerEvents) == 0 {
		return false
	}
	seen := map[string]bool{}
	events := input.TriggerEvents[:0]
	for _, event := range input.TriggerEvents {
		event = strings.ToUpper(required(event))
		if !map[string]bool{"SCAN_COMPLETED": true, "CRITICAL_REACHABLE": true}[event] || seen[event] {
			return false
		}
		seen[event] = true
		events = append(events, event)
	}
	input.TriggerEvents = events
	return true
}

func (h *WebhookHandler) List(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	query := repository.ApplyDataScope(h.db.WithContext(c.Request.Context()), p, "webhook_configs.dept_id", "webhook_configs.created_by")
	var configs []model.WebhookConfig
	if err := query.Order("id DESC").Find(&configs).Error; writeError(c, err, "") {
		return
	}
	items := make([]webhookView, 0, len(configs))
	for _, config := range configs {
		items = append(items, makeWebhookView(config))
	}
	response.OK(c, items)
}

func (h *WebhookHandler) Create(c *gin.Context) {
	p, input, ok := h.input(c)
	if !ok {
		return
	}
	if err := service.ValidateWebhookURL(input.URL); err != nil {
		response.BadRequest(c, err.Error(), nil)
		return
	}
	deptID := p.User.DeptID
	if input.DeptID != nil {
		deptID = *input.DeptID
	}
	if err := repository.CheckAccess(c.Request.Context(), h.db, p, repository.OwnedResource{DeptID: deptID, CreatedBy: p.User.ID}); writeError(c, err, "") {
		return
	}
	urlEncrypted, err := secretcrypto.Encrypt(input.URL, h.masterKey)
	if err != nil {
		writeError(c, err, "")
		return
	}
	secretEncrypted, err := secretcrypto.Encrypt(input.Secret, h.masterKey)
	if err != nil {
		writeError(c, err, "")
		return
	}
	events, _ := json.Marshal(input.TriggerEvents)
	config := model.WebhookConfig{DeptID: deptID, Name: input.Name, ChannelType: input.ChannelType, URLEncrypted: urlEncrypted, SecretEncrypted: secretEncrypted, TriggerEvents: events, Enabled: input.Enabled, CreatedBy: &p.User.ID}
	if err := h.db.WithContext(c.Request.Context()).Create(&config).Error; writeError(c, err, "") {
		return
	}
	audit(c, h.db, p, "WEBHOOK_CREATE", "webhook", strconv.FormatInt(config.ID, 10), gin.H{"name": config.Name, "channel_type": config.ChannelType})
	response.OK(c, makeWebhookView(config))
}

func (h *WebhookHandler) Update(c *gin.Context) {
	p, config, ok := h.load(c)
	if !ok {
		return
	}
	_, input, ok := h.input(c)
	if !ok {
		return
	}
	events, _ := json.Marshal(input.TriggerEvents)
	updates := map[string]interface{}{"name": input.Name, "channel_type": input.ChannelType, "trigger_events": events, "enabled": input.Enabled, "updated_at": time.Now().UTC()}
	if input.URL != "" {
		if err := service.ValidateWebhookURL(input.URL); err != nil {
			response.BadRequest(c, err.Error(), nil)
			return
		}
		encrypted, err := secretcrypto.Encrypt(input.URL, h.masterKey)
		if err != nil {
			writeError(c, err, "")
			return
		}
		updates["url_encrypted"] = encrypted
	}
	if input.Secret != "" {
		encrypted, err := secretcrypto.Encrypt(input.Secret, h.masterKey)
		if err != nil {
			writeError(c, err, "")
			return
		}
		updates["secret_encrypted"] = encrypted
	}
	if err := h.db.WithContext(c.Request.Context()).Model(config).Updates(updates).Error; writeError(c, err, "") {
		return
	}
	if err := h.db.WithContext(c.Request.Context()).First(config, config.ID).Error; writeError(c, err, "") {
		return
	}
	audit(c, h.db, p, "WEBHOOK_UPDATE", "webhook", strconv.FormatInt(config.ID, 10), nil)
	response.OK(c, makeWebhookView(*config))
}

func (h *WebhookHandler) Delete(c *gin.Context) {
	p, config, ok := h.load(c)
	if !ok {
		return
	}
	if err := h.db.WithContext(c.Request.Context()).Delete(config).Error; writeError(c, err, "") {
		return
	}
	audit(c, h.db, p, "WEBHOOK_DELETE", "webhook", strconv.FormatInt(config.ID, 10), nil)
	response.OK(c, gin.H{"deleted": true})
}

func (h *WebhookHandler) Test(c *gin.Context) {
	p, config, ok := h.load(c)
	if !ok {
		return
	}
	if err := h.notifier.SendTest(c.Request.Context(), config); err != nil {
		response.Upstream(c, "Webhook 测试发送失败："+err.Error())
		return
	}
	audit(c, h.db, p, "WEBHOOK_TEST", "webhook", strconv.FormatInt(config.ID, 10), nil)
	response.OK(c, gin.H{"sent": true})
}

func (h *WebhookHandler) input(c *gin.Context) (*middleware.Principal, webhookInput, bool) {
	p, ok := principal(c)
	if !ok {
		return nil, webhookInput{}, false
	}
	var input webhookInput
	if err := c.ShouldBindJSON(&input); err != nil || !validateWebhookInput(&input) {
		response.BadRequest(c, "请填写有效的名称、渠道和触发事件", nil)
		return nil, input, false
	}
	return p, input, true
}

func (h *WebhookHandler) load(c *gin.Context) (*middleware.Principal, *model.WebhookConfig, bool) {
	p, ok := principal(c)
	if !ok {
		return nil, nil, false
	}
	id, ok := pathID(c, "id")
	if !ok {
		return nil, nil, false
	}
	var config model.WebhookConfig
	if err := h.db.WithContext(c.Request.Context()).First(&config, id).Error; writeError(c, err, "Webhook 不存在") {
		return nil, nil, false
	}
	createdBy := int64(0)
	if config.CreatedBy != nil {
		createdBy = *config.CreatedBy
	}
	if err := repository.CheckAccess(c.Request.Context(), h.db, p, repository.OwnedResource{ID: config.ID, DeptID: config.DeptID, CreatedBy: createdBy}); writeError(c, err, "") {
		return nil, nil, false
	}
	return p, &config, true
}
