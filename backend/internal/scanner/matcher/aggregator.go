package matcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"gorm.io/gorm"
	"scagent/backend/internal/model"
)

type cacheEntry struct {
	matches   []MatchedVuln
	expiresAt time.Time
}

type Aggregator struct {
	db         *gorm.DB
	masterKey  string
	fallbacks  map[string]string
	registered map[string]VulnProvider
	cache      sync.Map
	group      singleflight.Group
}

func NewAggregator(db *gorm.DB, masterKey string, fallbacks map[string]string) *Aggregator {
	return &Aggregator{db: db, masterKey: masterKey, fallbacks: fallbacks, registered: map[string]VulnProvider{}}
}

func (a *Aggregator) RegisterProvider(provider VulnProvider) {
	a.registered[provider.Name()] = provider
}

func (a *Aggregator) providers(ctx context.Context, requested []string) ([]VulnProvider, []string, error) {
	providers := make([]VulnProvider, 0, len(requested))
	warnings := make([]string, 0)
	proxyURL := ""
	if a.db != nil {
		var err error
		proxyURL, err = LoadProxyURL(ctx, a.db, a.masterKey, ProxyTargetVulnerability)
		if err != nil {
			return nil, warnings, err
		}
	}
	for _, name := range requested {
		if registered, found := a.registered[name]; found {
			providers = append(providers, registered)
			continue
		}
		integration, err := LoadIntegration(ctx, a.db, a.masterKey, name)
		if err != nil {
			return nil, warnings, err
		}
		if !integration.Enabled {
			warnings = append(warnings, name+" 未启用，已跳过")
			continue
		}
		if integration.Secret == "" {
			integration.Secret = a.fallbacks[name]
		}
		timeout := time.Duration(integration.Settings.TimeoutSec) * time.Second
		switch name {
		case "osv":
			provider := NewOSVProvider(integration.Settings.BaseURL, proxyURL)
			if timeout > 0 {
				provider.client.client.Timeout = timeout
			}
			providers = append(providers, provider)
		case "ghsa":
			provider := NewGHSAProvider(integration.Settings.BaseURL, integration.Secret, proxyURL)
			if timeout > 0 {
				provider.client.client.Timeout = timeout
			}
			providers = append(providers, provider)
		case "snyk":
			orgID := integration.Settings.OrgID
			if orgID == "" {
				orgID = a.fallbacks["snyk_org_id"]
			}
			if orgID == "" || integration.Secret == "" {
				warnings = append(warnings, "Snyk 未配置 org_id 或 Token，已跳过")
				continue
			}
			provider := NewSnykProvider(integration.Settings.BaseURL, orgID, integration.Secret, proxyURL)
			if timeout > 0 {
				provider.client.client.Timeout = timeout
			}
			providers = append(providers, provider)
		}
	}
	return providers, warnings, nil
}

func (a *Aggregator) Match(ctx context.Context, task *model.ScanTask, components []model.TaskComponent, progress Progress) (Summary, error) {
	var requested []string
	if err := json.Unmarshal(task.VulnProviders, &requested); err != nil || len(requested) == 0 {
		requested = []string{"osv"}
	}
	providers, warnings, err := a.providers(ctx, requested)
	if err != nil {
		return Summary{}, err
	}
	for _, warning := range warnings {
		progress("WARN", warning)
	}
	if len(providers) == 0 {
		progress("WARN", "没有已启用且配置完整的漏洞情报源；组件与 SBOM 已保留，未声称完成漏洞匹配")
		return Summary{}, errors.New("no enabled vulnerability provider is configured")
	}
	matches, providerErrors := a.queryProviders(ctx, providers, components, progress)
	for _, providerError := range providerErrors {
		progress("WARN", providerError)
	}
	if len(matches) == 0 && len(providerErrors) == len(providers) {
		return Summary{}, errors.New("all configured vulnerability providers failed")
	}
	if err := a.persistMatches(ctx, task.ID, components, matches); err != nil {
		return Summary{}, err
	}
	return a.persistedSummary(ctx, task.ID)
}

func (a *Aggregator) persistedSummary(ctx context.Context, taskID int64) (Summary, error) {
	summary := Summary{}
	err := a.db.WithContext(ctx).Model(&model.TaskVulnerability{}).Where("task_id = ?", taskID).Select(`COUNT(*) AS total,
		COALESCE(SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END), 0) AS critical,
		COALESCE(SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END), 0) AS high,
		COALESCE(SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END), 0) AS medium,
		COALESCE(SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END), 0) AS low`).Scan(&summary).Error
	return summary, err
}

func (a *Aggregator) queryProviders(ctx context.Context, providers []VulnProvider, components []model.TaskComponent, progress Progress) (map[string][]MatchedVuln, []string) {
	type providerResult struct {
		matches map[string][]MatchedVuln
		err     error
	}
	var group sync.WaitGroup
	results := make([]providerResult, len(providers))
	for i, provider := range providers {
		i, provider := i, provider
		group.Add(1)
		go func() {
			defer group.Done()
			selected := components
			if provider.Name() == "snyk" {
				selected = make([]model.TaskComponent, 0)
				for _, component := range components {
					if component.IsDirect {
						selected = append(selected, component)
					}
				}
				progress("INFO", "Snyk 自动扫描仅查询直接依赖，其他组件可在在线查询中复核")
			}
			matches := map[string][]MatchedVuln{}
			missing := make([]model.TaskComponent, 0)
			seen := map[string]bool{}
			unresolved := 0
			for _, component := range selected {
				key := componentMatchKey(component)
				if key == "" || component.PURL == "" && provider.Name() != "osv" {
					unresolved++
					continue
				}
				cacheKey := provider.Name() + "\x00" + key
				if cached, found := a.cache.Load(cacheKey); found && time.Now().Before(cached.(cacheEntry).expiresAt) {
					matches[key] = append(matches[key], cached.(cacheEntry).matches...)
					continue
				}
				if !seen[key] {
					seen[key] = true
					missing = append(missing, component)
				}
			}
			if unresolved > 0 {
				progress("INFO", fmt.Sprintf("%s 跳过 %d 个未锁定精确版本的依赖约束", provider.Name(), unresolved))
			}
			if len(missing) > 0 {
				value, err, _ := a.group.Do(provider.Name()+"\x00"+componentBatchDigest(missing), func() (interface{}, error) {
					found, queryErr := provider.MatchBatch(ctx, missing)
					for _, component := range missing {
						key := componentMatchKey(component)
						a.cache.Store(provider.Name()+"\x00"+key, cacheEntry{matches: found[key], expiresAt: time.Now().Add(6 * time.Hour)})
					}
					return found, queryErr
				})
				if value != nil {
					for key, vulnerabilities := range value.(map[string][]MatchedVuln) {
						matches[key] = append(matches[key], vulnerabilities...)
					}
				}
				if err != nil {
					results[i] = providerResult{matches: matches, err: err}
					return
				}
			}
			results[i] = providerResult{matches: matches}
			progress("INFO", provider.Name()+" 情报查询完成")
		}()
	}
	group.Wait()
	merged := map[string][]MatchedVuln{}
	failures := make([]string, 0)
	for i, result := range results {
		if result.err != nil {
			failures = append(failures, fmt.Sprintf("%s 查询失败，已按单源降级: %v", providers[i].Name(), result.err))
		}
		for purl, vulnerabilities := range result.matches {
			merged[purl] = append(merged[purl], vulnerabilities...)
		}
	}
	for purl, vulnerabilities := range merged {
		merged[purl] = MergeVulnerabilities(vulnerabilities)
	}
	return merged, failures
}

func (a *Aggregator) OnlineLookup(ctx context.Context, purl string, requested []string) (map[string]interface{}, error) {
	parsed, err := ParsePURL(purl)
	if err != nil {
		return nil, err
	}
	if len(requested) == 0 {
		requested = []string{"osv", "ghsa"}
	}
	providers, warnings, err := a.providers(ctx, requested)
	if err != nil {
		return nil, err
	}
	component := model.TaskComponent{PURL: purl, Ecosystem: parsed.Ecosystem, Name: parsed.Name, Version: parsed.Version, IsDirect: true}
	byProvider := make(map[string]interface{}, len(providers))
	all := make([]MatchedVuln, 0)
	var lock sync.Mutex
	var group sync.WaitGroup
	for _, provider := range providers {
		provider := provider
		group.Add(1)
		go func() {
			defer group.Done()
			found, queryErr := provider.MatchBatch(ctx, []model.TaskComponent{component})
			lock.Lock()
			defer lock.Unlock()
			if queryErr != nil {
				byProvider[provider.Name()] = map[string]interface{}{"success": false, "error": queryErr.Error(), "vulnerabilities": []MatchedVuln{}}
				warnings = append(warnings, provider.Name()+" 查询失败: "+queryErr.Error())
				return
			}
			vulnerabilities := found[purl]
			if vulnerabilities == nil {
				vulnerabilities = []MatchedVuln{}
			}
			byProvider[provider.Name()] = map[string]interface{}{"success": true, "vulnerabilities": vulnerabilities}
			all = append(all, vulnerabilities...)
		}()
	}
	group.Wait()
	merged := MergeVulnerabilities(all)
	if merged == nil {
		merged = []MatchedVuln{}
	}
	return map[string]interface{}{"purl": purl, "component": parsed, "by_provider": byProvider, "merged": merged, "sources": map[string][]MatchedVuln{purl: merged}, "warnings": warnings}, nil
}
