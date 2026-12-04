package matcher

import (
	"context"
	"encoding/json"
	"time"

	"gorm.io/gorm"
	"scagent/backend/internal/model"
	secretcrypto "scagent/backend/internal/pkg/crypto"
)

type IntegrationSettings struct {
	BaseURL            string `json:"base_url"`
	OrgID              string `json:"org_id"`
	ModelName          string `json:"model_name"`
	TimeoutSec         int    `json:"timeout_sec"`
	ProxyURL           string `json:"proxy_url,omitempty"`
	ProxyUsername      string `json:"proxy_username,omitempty"`
	ApplyVulnerability bool   `json:"apply_vulnerability"`
	ApplyAI            bool   `json:"apply_ai"`
}

type LoadedIntegration struct {
	ProviderKey string
	Enabled     bool
	Settings    IntegrationSettings
	Secret      string
	UpdatedAt   time.Time
}

func LoadIntegration(ctx context.Context, db *gorm.DB, masterKey, providerKey string) (LoadedIntegration, error) {
	var stored model.SystemIntegration
	if err := db.WithContext(ctx).First(&stored, "provider_key = ?", providerKey).Error; err != nil {
		return LoadedIntegration{}, err
	}
	var settings IntegrationSettings
	if len(stored.ConfigJSON) > 0 {
		if err := json.Unmarshal(stored.ConfigJSON, &settings); err != nil {
			return LoadedIntegration{}, err
		}
	}
	secret, err := secretcrypto.Decrypt(stored.SecretEncrypted, masterKey)
	if err != nil {
		return LoadedIntegration{}, err
	}
	return LoadedIntegration{ProviderKey: stored.ProviderKey, Enabled: stored.Enabled, Settings: settings, Secret: secret, UpdatedAt: stored.UpdatedAt}, nil
}
