package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"gorm.io/gorm"
	"scagent/backend/internal/model"
	"scagent/backend/internal/scanner/matcher"
	"scagent/backend/internal/scanner/parser"
	"scagent/backend/internal/scanner/parser/component"
	"scagent/backend/internal/scanner/parser/cpp"
	"scagent/backend/internal/scanner/parser/maven"
	"scagent/backend/internal/scanner/parser/nuget"
	"scagent/backend/internal/scanner/parser/rust"
	"scagent/backend/internal/scanner/sbom"
	"scagent/backend/internal/scanner/source"
	"scagent/backend/internal/scanner/worker"
)

type AutoAnalyzer interface {
	AutoTriage(context.Context, int64, string, worker.Reporter) error
}

type ScanExecutor struct {
	db               *gorm.DB
	git              *GitClient
	matcher          matcher.Engine
	analyzer         AutoAnalyzer
	mavenOptions     maven.ScanOptions
	multiLangOptions parser.DirectoryOptions
}

func NewScanExecutor(db *gorm.DB, git *GitClient, engine matcher.Engine) *ScanExecutor {
	return &ScanExecutor{db: db, git: git, matcher: engine, mavenOptions: maven.DefaultScanOptions(), multiLangOptions: parser.DirectoryOptions{Rust: rust.DefaultScanOptions(), NuGet: nuget.DefaultScanOptions(), CPP: cpp.DefaultScanOptions()}}
}

func (e *ScanExecutor) SetAutoAnalyzer(analyzer AutoAnalyzer) { e.analyzer = analyzer }
func (e *ScanExecutor) SetMavenOptions(options maven.ScanOptions) {
	e.mavenOptions = options
}
func (e *ScanExecutor) SetMavenAIResolver(resolver maven.AIResolver) {
	e.mavenOptions.AIResolver = resolver
}
func (e *ScanExecutor) SetMultiLangAIResolver(resolver component.AIResolver) {
	e.multiLangOptions.Rust.AIResolver = resolver
	e.multiLangOptions.NuGet.AIResolver = resolver
	e.multiLangOptions.CPP.AIResolver = resolver
}

func (e *ScanExecutor) Execute(ctx context.Context, task *model.ScanTask, workDir string, report worker.Reporter) error {
	if e.matcher == nil {
		return errors.New("vulnerability matcher is not configured")
	}
	switch task.SourceType {
	case "UPLOAD":
		if err := verifyUpload(task.UploadFilePath, task.UploadFileSHA256); err != nil {
			return err
		}
		if err := source.ExtractArchive(ctx, task.UploadFilePath, workDir); err != nil {
			return fmt.Errorf("安全解压失败: %w", err)
		}
		report("PARSING", 25, "PARSE", "INFO", "压缩包安全校验与解压完成")
	case "GIT":
		var config *model.GitConfig
		if task.GitConfigID != nil {
			var stored model.GitConfig
			if err := e.db.WithContext(ctx).First(&stored, *task.GitConfigID).Error; err != nil {
				return fmt.Errorf("加载 Git 凭证: %w", err)
			}
			config = &stored
		}
		commit, err := e.git.Clone(ctx, task.GitURL, task.GitBranch, workDir, config)
		if err != nil {
			return err
		}
		if err := e.db.WithContext(ctx).Model(task).Update("git_commit_sha", commit).Error; err != nil {
			return err
		}
		report("PARSING", 25, "PARSE", "INFO", "Git 浅克隆完成，已记录扫描 Commit")
	default:
		return errors.New("unsupported scan source")
	}
	var ecosystems []string
	if err := json.Unmarshal(task.Ecosystems, &ecosystems); err != nil || len(ecosystems) == 0 {
		ecosystems = []string{"java", "python", "php", "go", "npm", "rust", "nuget", "cpp"}
	}
	options := e.multiLangOptions
	options.Maven = e.mavenOptions
	components, mavenResult, err := parser.ParseDirectoryOutcome(ctx, workDir, ecosystems, options)
	if err != nil {
		return fmt.Errorf("解析依赖清单: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if mavenResult != nil {
		report("PARSING", 45, "MAVEN", "INFO", "Maven 解析模式："+mavenResult.ModeUsed)
		if mavenResult.DowngradeMsg != "" {
			report("PARSING", 46, "MAVEN", "WARN", "Maven 解析降级与告警："+mavenResult.DowngradeMsg)
		}
	}
	report("MATCHING", 55, "NORMALIZE", "INFO", fmt.Sprintf("依赖解析完成，共识别 %d 个组件", len(components)))
	document := sbom.Generate(task.TaskNo, components)
	encodedSBOM, err := json.Marshal(document)
	if err != nil {
		return err
	}
	var triageHistory []triageSnapshot
	if err := e.db.WithContext(ctx).Table("task_vulnerabilities").Select("task_components.purl, vulnerabilities.vuln_id, task_vulnerabilities.triage_status, task_vulnerabilities.triage_comment, task_vulnerabilities.assignee_id, task_vulnerabilities.due_date, task_vulnerabilities.fix_pr_url, task_vulnerabilities.triaged_by, task_vulnerabilities.triaged_at").Joins("JOIN task_components ON task_components.id = task_vulnerabilities.component_id").Joins("JOIN vulnerabilities ON vulnerabilities.id = task_vulnerabilities.vulnerability_id").Where("task_vulnerabilities.task_id = ?", task.ID).Scan(&triageHistory).Error; err != nil {
		return fmt.Errorf("保存重扫前的人工处置: %w", err)
	}
	stored := make([]model.TaskComponent, 0, len(components))
	for _, component := range components {
		stored = append(stored, model.TaskComponent{TaskID: task.ID, Ecosystem: component.Ecosystem, Name: component.Name, Version: component.Version, PURL: component.PURL, License: component.License, LicenseRisk: component.LicenseRisk, HasInstallScript: component.HasInstallScript, IsDirect: component.IsDirect, ManifestPath: component.ManifestPath, ParentPURL: component.ParentPURL, DependencyDepth: component.DependencyDepth, Scope: component.Scope, ResolutionSource: component.ResolutionSource, Confidence: component.Confidence, UnresolvedReason: component.UnresolvedReason, GitCommit: component.GitCommit})
	}
	if err := e.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("task_id = ?", task.ID).Delete(&model.AIAnalysis{}).Error; err != nil {
			return err
		}
		if err := tx.Where("task_id = ?", task.ID).Delete(&model.TaskComponent{}).Error; err != nil {
			return err
		}
		if len(stored) > 0 {
			if err := tx.CreateInBatches(&stored, 200).Error; err != nil {
				return err
			}
		}
		return tx.Model(&model.ScanTask{}).Where("id = ?", task.ID).Updates(map[string]interface{}{"sbom_cyclonedx": model.JSONB(encodedSBOM), "component_count": len(stored), "vuln_total": 0, "vuln_critical": 0, "vuln_high": 0, "vuln_medium": 0, "vuln_low": 0}).Error
	}); err != nil {
		return err
	}
	summary, err := e.matcher.Match(ctx, task, stored, func(level, message string) {
		report("MATCHING", 80, "MATCH", level, message)
	})
	if err != nil {
		return fmt.Errorf("漏洞匹配: %w", err)
	}
	restored, err := e.restoreTriage(ctx, task.ID, triageHistory)
	if err != nil {
		return fmt.Errorf("恢复重扫前的人工处置: %w", err)
	}
	if restored > 0 {
		report("MATCHING", 92, "MATCH", "INFO", fmt.Sprintf("已按组件 PURL 与漏洞规范 ID 恢复 %d 条人工处置", restored))
	}
	if err := e.db.WithContext(ctx).Model(&model.ScanTask{}).Where("id = ?", task.ID).Updates(map[string]interface{}{"vuln_total": summary.Total, "vuln_critical": summary.Critical, "vuln_high": summary.High, "vuln_medium": summary.Medium, "vuln_low": summary.Low}).Error; err != nil {
		return err
	}
	report("MATCHING", 95, "MATCH", "INFO", fmt.Sprintf("漏洞匹配完成，共命中 %d 项风险", summary.Total))
	if task.EnableAITriage {
		if e.analyzer == nil {
			report("AI_ANALYZING", 98, "AI", "WARN", "AI 服务未配置，已保留扫描结果")
		} else if err := e.analyzer.AutoTriage(ctx, task.ID, workDir, report); err != nil {
			return fmt.Errorf("AI 自动研判: %w", err)
		}
	}
	return nil
}

func verifyUpload(path, expectedSHA256 string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open uploaded source: %w", err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	if actual := hex.EncodeToString(hash.Sum(nil)); actual != expectedSHA256 {
		return errors.New("uploaded source checksum changed; upload it again")
	}
	return nil
}
