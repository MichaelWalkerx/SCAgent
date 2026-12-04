package matcher

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"gorm.io/gorm"
	nethttp "scagent/backend/internal/pkg/nethttp"
)

const ProxyProviderKey = "proxy"

type ProxyTarget string

const (
	ProxyTargetVulnerability ProxyTarget = "vulnerability"
	ProxyTargetAI            ProxyTarget = "ai"
)

// LoadProxyURL resolves the current global proxy for one outbound request
// class. A missing row keeps upgrades compatible until the seed creates it.
func LoadProxyURL(ctx context.Context, db *gorm.DB, masterKey string, target ProxyTarget) (string, error) {
	integration, err := LoadIntegration(ctx, db, masterKey, ProxyProviderKey)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return proxyURLFromIntegration(integration, target)
}

func proxyURLFromIntegration(integration LoadedIntegration, target ProxyTarget) (string, error) {
	if !integration.Enabled {
		return "", nil
	}
	if target == ProxyTargetVulnerability && !integration.Settings.ApplyVulnerability || target == ProxyTargetAI && !integration.Settings.ApplyAI {
		return "", nil
	}
	if target != ProxyTargetVulnerability && target != ProxyTargetAI {
		return "", errors.New("未知的代理应用范围")
	}
	parsed, err := nethttp.ParseProxyURL(integration.Settings.ProxyURL)
	if err != nil {
		return "", err
	}
	if username := strings.TrimSpace(integration.Settings.ProxyUsername); username != "" {
		parsed.User = url.UserPassword(username, integration.Secret)
	}
	return parsed.String(), nil
}
