package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/agent"
	"scagent/backend/internal/model"
	secretcrypto "scagent/backend/internal/pkg/crypto"
	nethttp "scagent/backend/internal/pkg/nethttp"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/scanner/matcher"
)

type IntegrationHandler struct {
	db        *gorm.DB
	masterKey string
	fallbacks map[string]string
}

func NewIntegrationHandler(db *gorm.DB, masterKey string, fallbacks map[string]string) *IntegrationHandler {
	return &IntegrationHandler{db: db, masterKey: masterKey, fallbacks: fallbacks}
}

type integrationInput struct {
	Enabled bool                        `json:"enabled"`
	Config  matcher.IntegrationSettings `json:"config_json"`
	Secret  string                      `json:"secret"`
}

func normalizeIntegration(provider string, input *integrationInput) error {
	input.Config.BaseURL = strings.TrimRight(required(input.Config.BaseURL), "/")
	input.Config.OrgID = required(input.Config.OrgID)
	input.Config.ModelName = required(input.Config.ModelName)
	input.Config.ProxyURL = required(input.Config.ProxyURL)
	input.Config.ProxyUsername = required(input.Config.ProxyUsername)
	if input.Config.TimeoutSec == 0 {
		input.Config.TimeoutSec = 30
	}
	if input.Config.TimeoutSec < 1 || input.Config.TimeoutSec > 300 {
		return errors.New("超时时间须在 1 到 300 秒之间")
	}
	if input.Config.BaseURL != "" {
		parsed, err := url.Parse(input.Config.BaseURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return errors.New("Endpoint 必须是不含凭证的 HTTP(S) 地址")
		}
	}
	if provider == matcher.ProxyProviderKey {
		if input.Config.ProxyURL != "" {
			parsed, err := nethttp.ParseProxyURL(input.Config.ProxyURL)
			if err != nil {
				return err
			}
			if parsed.User != nil {
				return errors.New("代理地址不能内嵌账号密码，请使用独立的账号和密码字段")
			}
		}
		if input.Enabled && input.Config.ProxyURL == "" {
			return errors.New("启用代理前须填写代理地址")
		}
		if input.Enabled && !input.Config.ApplyVulnerability && !input.Config.ApplyAI {
			return errors.New("启用代理前须至少选择一个应用范围")
		}
		return nil
	}
	switch provider {
	case "osv", "ghsa":
		if input.Config.BaseURL == "" {
			return errors.New("情报源 Endpoint 不能为空")
		}
	case "snyk":
		if input.Enabled && (input.Config.BaseURL == "" || input.Config.OrgID == "") {
			return errors.New("启用 Snyk 前须填写 Endpoint 与组织 ID")
		}
	case "llm":
		if input.Enabled && (input.Config.BaseURL == "" || input.Config.ModelName == "") {
			return errors.New("启用 LLM 前须填写 OpenAI 兼容 Endpoint 与模型名称")
		}
	default:
		return errors.New("不支持的集成类型")
	}
	return nil
}

func (h *IntegrationHandler) List(c *gin.Context) {
	items := make([]model.SystemIntegration, 0)
	if err := h.db.WithContext(c.Request.Context()).Order("id").Find(&items).Error; writeError(c, err, "") {
		return
	}
	for i := range items {
		items[i].HasSecret = items[i].SecretEncrypted != "" || h.fallbacks[items[i].ProviderKey] != ""
	}
	response.OK(c, items)
}

func (h *IntegrationHandler) Update(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	provider := c.Param("provider_key")
	var input integrationInput
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "请求格式不正确", nil)
		return
	}
	if err := normalizeIntegration(provider, &input); err != nil {
		response.BadRequest(c, err.Error(), nil)
		return
	}
	var stored model.SystemIntegration
	if err := h.db.WithContext(c.Request.Context()).First(&stored, "provider_key = ?", provider).Error; writeError(c, err, "集成配置不存在") {
		return
	}
	configJSON, _ := json.Marshal(input.Config)
	updates := map[string]interface{}{"enabled": input.Enabled, "config_json": model.JSONB(configJSON), "updated_by": p.User.ID}
	if input.Secret != "" {
		encrypted, err := secretcrypto.Encrypt(input.Secret, h.masterKey)
		if err != nil {
			writeError(c, err, "")
			return
		}
		updates["secret_encrypted"] = encrypted
	}
	if provider == matcher.ProxyProviderKey && input.Config.ProxyUsername == "" {
		updates["secret_encrypted"] = ""
		stored.SecretEncrypted = ""
	}
	if err := h.db.WithContext(c.Request.Context()).Model(&stored).Updates(updates).Error; writeError(c, err, "") {
		return
	}
	detail := map[string]interface{}{"enabled": input.Enabled, "secret_rotated": input.Secret != ""}
	if provider == matcher.ProxyProviderKey {
		detail["apply_vulnerability"] = input.Config.ApplyVulnerability
		detail["apply_ai"] = input.Config.ApplyAI
	}
	audit(c, h.db, p, "INTEGRATION_UPDATE", "integration", provider, detail)
	response.OK(c, gin.H{"provider_key": provider, "enabled": input.Enabled, "config_json": input.Config, "has_secret": stored.SecretEncrypted != "" || input.Secret != "" || h.fallbacks[provider] != ""})
}

func (h *IntegrationHandler) Test(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	provider := c.Param("provider_key")
	integration, err := matcher.LoadIntegration(c.Request.Context(), h.db, h.masterKey, provider)
	if err != nil {
		writeError(c, err, "集成配置不存在")
		return
	}
	if integration.Secret == "" {
		integration.Secret = h.fallbacks[provider]
	}
	var proxyURL string
	if provider == "llm" || provider == "osv" || provider == "ghsa" || provider == "snyk" {
		target := matcher.ProxyTargetVulnerability
		if provider == "llm" {
			target = matcher.ProxyTargetAI
		}
		proxyURL, err = matcher.LoadProxyURL(c.Request.Context(), h.db, h.masterKey, target)
		if err != nil {
			response.BadRequest(c, "代理配置不可用，请先修正全局网络代理", nil)
			return
		}
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), time.Duration(integration.Settings.TimeoutSec)*time.Second)
	defer cancel()
	started := time.Now()
	switch provider {
	case "llm":
		client := agent.NewLLMClient(agent.LLMConfig{BaseURL: integration.Settings.BaseURL, Model: integration.Settings.ModelName, APIKey: integration.Secret, ProxyURL: proxyURL, Timeout: time.Duration(integration.Settings.TimeoutSec) * time.Second})
		err = client.Test(ctx)
	case "osv", "ghsa", "snyk":
		if provider == "snyk" && integration.Settings.OrgID == "" {
			integration.Settings.OrgID = h.fallbacks["snyk_org_id"]
		}
		var vulnerabilityProvider matcher.VulnProvider
		switch provider {
		case "osv":
			vulnerabilityProvider = matcher.NewOSVProvider(integration.Settings.BaseURL, proxyURL)
		case "ghsa":
			vulnerabilityProvider = matcher.NewGHSAProvider(integration.Settings.BaseURL, integration.Secret, proxyURL)
		case "snyk":
			if integration.Secret == "" || integration.Settings.OrgID == "" {
				response.BadRequest(c, "Snyk 连接测试需要 org_id 和 Token", nil)
				return
			}
			vulnerabilityProvider = matcher.NewSnykProvider(integration.Settings.BaseURL, integration.Settings.OrgID, integration.Secret, proxyURL)
		}
		var matches map[string][]matcher.MatchedVuln
		matches, err = vulnerabilityProvider.MatchBatch(ctx, []model.TaskComponent{{PURL: "pkg:npm/lodash@4.17.20", Ecosystem: "npm", Name: "lodash", Version: "4.17.20", IsDirect: true}})
		if err == nil {
			audit(c, h.db, p, "INTEGRATION_TEST", "integration", provider, gin.H{"success": true, "duration_ms": time.Since(started).Milliseconds(), "proxy_used": proxyURL != ""})
			response.OK(c, gin.H{"success": true, "provider_key": provider, "matches": matches["pkg:npm/lodash@4.17.20"], "duration_ms": time.Since(started).Milliseconds(), "proxy_used": proxyURL != ""})
			return
		}
	default:
		response.BadRequest(c, "不支持的集成类型", nil)
		return
	}
	if err != nil {
		audit(c, h.db, p, "INTEGRATION_TEST", "integration", provider, gin.H{"success": false, "proxy_used": proxyURL != ""})
		response.Upstream(c, "连接测试失败，请检查 Endpoint、代理、凭证、模型名称与网络")
		return
	}
	audit(c, h.db, p, "INTEGRATION_TEST", "integration", provider, gin.H{"success": true, "duration_ms": time.Since(started).Milliseconds(), "proxy_used": proxyURL != ""})
	response.OK(c, gin.H{"success": true, "provider_key": provider, "duration_ms": time.Since(started).Milliseconds(), "proxy_used": proxyURL != ""})
}

func (h *IntegrationHandler) Available(c *gin.Context) {
	var items []model.SystemIntegration
	if err := h.db.WithContext(c.Request.Context()).Select("provider_key, enabled").Find(&items).Error; writeError(c, err, "") {
		return
	}
	response.OK(c, items)
}
