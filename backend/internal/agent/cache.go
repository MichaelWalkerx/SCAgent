package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"scagent/backend/internal/model"
)

const analysisCacheTTL = 7 * 24 * time.Hour

func AnalysisCacheKey(vulnerabilityID, componentPURL, codeFingerprint string) string {
	digest := sha256.Sum256([]byte(strings.TrimSpace(vulnerabilityID) + "|" + strings.TrimSpace(componentPURL) + "|" + codeFingerprint))
	return hex.EncodeToString(digest[:])
}

func BuildCodeFingerprint(ctx context.Context, tools *ReadOnlyTools, component model.TaskComponent) string {
	parts := make([]string, 0, 2)
	keyword := component.Name
	if component.Ecosystem == "cargo" {
		keyword = strings.ReplaceAll(keyword, "-", "_")
	} else {
		if pieces := strings.Split(keyword, ":"); len(pieces) == 2 {
			keyword = pieces[1]
		}
		if pieces := strings.Split(keyword, "/"); len(pieces) > 0 {
			keyword = pieces[len(pieces)-1]
		}
		if component.Ecosystem == "maven" {
			if index := strings.Index(keyword, "-"); index > 0 {
				keyword = keyword[:index]
			}
		}
	}
	if keyword != "" {
		arguments, _ := json.Marshal(map[string]interface{}{"keyword": regexp.QuoteMeta(keyword), "max_results": 10})
		toolName := "search_code_usage"
		if component.Ecosystem == "maven" {
			toolName = "search_java_code"
		}
		if result, err := tools.Execute(ctx, toolName, string(arguments)); err == nil {
			parts = append(parts, normalizedEvidenceJSON(result))
		}
	}
	if component.ManifestPath != "" {
		arguments, _ := json.Marshal(map[string]string{"manifest_path": component.ManifestPath})
		if result, err := tools.Execute(ctx, "read_manifest_snippet", string(arguments)); err == nil {
			parts = append(parts, normalizedEvidenceJSON(result))
		}
	}
	sort.Strings(parts)
	digest := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(digest[:])
}

func normalizedEvidenceJSON(value interface{}) string {
	encoded, _ := json.Marshal(value)
	var decoded interface{}
	if json.Unmarshal(encoded, &decoded) != nil {
		return ""
	}
	decoded = normalizeEvidenceValue(decoded)
	encoded, _ = json.Marshal(decoded)
	return string(encoded)
}

func normalizeEvidenceValue(value interface{}) interface{} {
	switch typed := value.(type) {
	case string:
		return strings.Join(strings.Fields(typed), " ")
	case []interface{}:
		result := make([]interface{}, len(typed))
		for index := range typed {
			result[index] = normalizeEvidenceValue(typed[index])
		}
		return result
	case map[string]interface{}:
		result := make(map[string]interface{}, len(typed))
		for key, item := range typed {
			result[key] = normalizeEvidenceValue(item)
		}
		return result
	default:
		return value
	}
}

func (e *Engine) runVulnerability(ctx context.Context, tools *ReadOnlyTools, prompt string, hit *model.TaskVulnerability, emit EventFunc) (AnalysisReport, Usage, string, bool, error) {
	client, modelName, err := e.clientFactory(ctx)
	if err != nil {
		return AnalysisReport{}, Usage{}, "", false, err
	}
	fingerprint := BuildCodeFingerprint(ctx, tools, hit.Component)
	cacheKey := AnalysisCacheKey(hit.Vulnerability.VulnID, hit.Component.PURL, fingerprint)
	var cached model.AIAnalysisCache
	err = e.db.WithContext(ctx).Where("cache_key = ? AND model_name = ? AND expires_at > ?", cacheKey, modelName, time.Now().UTC()).First(&cached).Error
	if err == nil {
		if updateErr := e.db.WithContext(ctx).Model(&model.AIAnalysisCache{}).Where("id = ?", cached.ID).UpdateColumn("hit_count", gorm.Expr("hit_count + 1")).Error; updateErr != nil {
			return AnalysisReport{}, Usage{}, modelName, false, updateErr
		}
		confidence := cached.Confidence
		report := AnalysisReport{RiskVerdict: cached.RiskVerdict, Confidence: &confidence, Summary: cached.Summary, RemediationPlan: cached.RemediationPlan, Evidence: []Evidence{}}
		if len(cached.EvidenceJSON) > 0 {
			if err := json.Unmarshal(cached.EvidenceJSON, &report.Evidence); err != nil {
				return AnalysisReport{}, Usage{}, modelName, false, fmt.Errorf("decode cached AI evidence: %w", err)
			}
		}
		if emit != nil {
			emit(Event{Type: "cache_hit", Message: "命中 AI 研判缓存，本次消耗 0 Token", Result: map[string]interface{}{"cache_key": cacheKey, "hit_count": cached.HitCount + 1}})
		}
		return report, Usage{}, modelName, true, nil
	}
	if err != nil && err != gorm.ErrRecordNotFound {
		return AnalysisReport{}, Usage{}, modelName, false, err
	}
	report, usage, err := e.runWithClient(ctx, client, modelName, tools, prompt, emit)
	if err != nil {
		return AnalysisReport{}, Usage{}, modelName, false, err
	}
	if report.Confidence == nil {
		return AnalysisReport{}, Usage{}, modelName, false, fmt.Errorf("AI report has no confidence")
	}
	evidence, _ := json.Marshal(report.Evidence)
	entry := model.AIAnalysisCache{CacheKey: cacheKey, ModelName: modelName, RiskVerdict: report.RiskVerdict, Confidence: *report.Confidence, Summary: report.Summary, RemediationPlan: report.RemediationPlan, EvidenceJSON: evidence, HitCount: 1, ExpiresAt: time.Now().UTC().Add(analysisCacheTTL)}
	if err := e.db.WithContext(ctx).Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "cache_key"}}, DoUpdates: clause.AssignmentColumns([]string{"model_name", "risk_verdict", "confidence", "summary", "remediation_plan", "evidence_json", "expires_at"})}).Create(&entry).Error; err != nil {
		return AnalysisReport{}, Usage{}, modelName, false, err
	}
	return report, usage, modelName, false, nil
}

func (e *Engine) teamTriageMemory(ctx context.Context, task *model.ScanTask, hit *model.TaskVulnerability) (string, error) {
	if e.db == nil {
		return "", nil
	}
	departmentIDs := []int64{task.DeptID}
	var department model.Department
	if err := e.db.WithContext(ctx).Select("id, ancestors").First(&department, task.DeptID).Error; err == nil {
		for _, part := range strings.Split(department.Ancestors, ",") {
			id, parseErr := strconv.ParseInt(part, 10, 64)
			if parseErr == nil && id > 0 {
				departmentIDs = append(departmentIDs, id)
				break
			}
		}
	}
	var memories []model.TriageKnowledge
	if err := e.db.WithContext(ctx).Where("dept_id IN ? AND deleted_at IS NULL AND package_name = ? AND (vuln_id = '' OR vuln_id = ?)", departmentIDs, hit.Component.Name, hit.Vulnerability.VulnID).Order("created_at DESC, id DESC").Limit(3).Find(&memories).Error; err != nil {
		return "", err
	}
	if len(memories) == 0 {
		return "", nil
	}
	encoded, _ := json.Marshal(memories)
	return "<team_triage_memory>" + string(encoded) + "</team_triage_memory>", nil
}
