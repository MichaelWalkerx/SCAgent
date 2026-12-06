package api

import (
	"context"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/agent"
	mavenagent "scagent/backend/internal/agent/maven"
	"scagent/backend/internal/config"
	"scagent/backend/internal/handler"
	"scagent/backend/internal/middleware"
	tokenauth "scagent/backend/internal/pkg/auth"
	"scagent/backend/internal/scanner/matcher"
	"scagent/backend/internal/scanner/worker"
	"scagent/backend/internal/service"
)

func RegisterRoutes(router *gin.Engine, cfg *config.Config, db *gorm.DB) *worker.Pool {
	router.Use(func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("Cache-Control", "no-store")
		c.Next()
	})
	router.GET("/healthz", handler.Health)
	tokens := tokenauth.NewTokenManager(cfg.JWTSecret, cfg.JWTAccessTTL, cfg.JWTRefreshTTL)
	authHandler := handler.NewAuthHandler(db, tokens)
	departments := handler.NewDepartmentHandler(db)
	users := handler.NewUserHandler(db)
	roles := handler.NewRoleHandler(db)
	git := service.NewGitClient(cfg.MasterKey, 5*time.Minute)
	gitConfigs := handler.NewGitConfigHandler(db, cfg.MasterKey)
	audits := handler.NewAuditHandler(db)
	lookup := matcher.NewAggregator(db, cfg.MasterKey, map[string]string{"ghsa": cfg.GitHubToken, "snyk": cfg.SnykToken, "snyk_org_id": cfg.SnykOrgID})
	executor := service.NewScanExecutor(db, git, lookup)
	executor.SetMavenOptions(cfg.Maven)
	aiEngine := agent.NewEngine(db, cfg.MasterKey, cfg.LLMAPIKey)
	executor.SetAutoAnalyzer(aiEngine)
	executor.SetMultiLangAIResolver(aiEngine)
	executor.SetMavenAIResolver(mavenagent.NewResolver(db, cfg.MasterKey, cfg.LLMAPIKey))
	notifier := service.NewNotifier(db, cfg.MasterKey)
	aiEngine.SetReachableNotifier(func(taskID, hitID int64) { notifier.NotifyCriticalReachable(context.Background(), taskID, hitID) })
	events := worker.NewEventBus()
	pool := worker.NewPool(db, events, executor, cfg.WorkerConcurrency, cfg.WorkDir)
	pool.SetNotifier(notifier)
	tasks := handler.NewTaskHandler(db, pool, events, cfg.UploadDir, cfg.MaxUploadMB)
	vulnerabilities := handler.NewVulnerabilityHandler(db, tasks, lookup)
	dashboard := handler.NewDashboardHandler(db, tasks)
	ai := handler.NewAIHandler(db, tasks, aiEngine, git, cfg.WorkDir)
	integrations := handler.NewIntegrationHandler(db, cfg.MasterKey, map[string]string{"ghsa": cfg.GitHubToken, "snyk": cfg.SnykToken, "llm": cfg.LLMAPIKey, "snyk_org_id": cfg.SnykOrgID})
	assets := handler.NewAssetHandler(service.NewAssetSearchService(db))
	reports := handler.NewReportHandler(db, tasks, service.NewReportGenerator())
	autoPR := handler.NewAutoPRHandler(db, tasks, service.NewAutoPRService(db, git, cfg.MasterKey, cfg.WorkDir))
	webhooks := handler.NewWebhookHandler(db, cfg.MasterKey, notifier)

	v1 := router.Group("/api/v1")
	v1.POST("/auth/login", authHandler.Login)
	v1.POST("/auth/refresh", authHandler.Refresh)
	authenticated := v1.Group("")
	authenticated.Use(middleware.JWTAuth(db, tokens))
	authenticated.POST("/auth/logout", authHandler.Logout)
	authenticated.GET("/auth/me", authHandler.Me)
	authenticated.PUT("/auth/password", authHandler.ChangePassword)
	authenticated.GET("/auth/tokens", authHandler.ListTokens)
	authenticated.POST("/auth/tokens", authHandler.CreateToken)
	authenticated.DELETE("/auth/tokens/:id", authHandler.RevokeToken)
	authenticated.GET("/departments/tree", departments.Tree)
	authenticated.POST("/departments", middleware.RequirePerm("dept:manage"), departments.Create)
	authenticated.PUT("/departments/:id", middleware.RequirePerm("dept:manage"), departments.Update)
	authenticated.DELETE("/departments/:id", middleware.RequirePerm("dept:manage"), departments.Delete)
	authenticated.GET("/users", middleware.RequirePerm("user:manage"), users.List)
	authenticated.GET("/users/assignees", middleware.RequirePerm("vuln:triage"), users.AssigneeOptions)
	authenticated.POST("/users", middleware.RequirePerm("user:manage"), users.Create)
	authenticated.PUT("/users/:id", middleware.RequirePerm("user:manage"), users.Update)
	authenticated.POST("/users/:id/reset-password", middleware.RequirePerm("user:manage"), users.ResetPassword)
	authenticated.GET("/roles", middleware.RequirePerm("role:manage"), roles.List)
	authenticated.GET("/roles/options", middleware.RequirePerm("user:manage"), roles.Options)
	authenticated.POST("/roles", middleware.RequirePerm("role:manage"), roles.Create)
	authenticated.PUT("/roles/:id", middleware.RequirePerm("role:manage"), roles.Update)
	authenticated.GET("/permissions", middleware.RequirePerm("role:manage"), roles.Permissions)
	authenticated.GET("/git-configs", middleware.RequirePerm("git_config:read"), gitConfigs.List)
	authenticated.POST("/git-configs", middleware.RequirePerm("git_config:write"), gitConfigs.Create)
	authenticated.PUT("/git-configs/:id", middleware.RequirePerm("git_config:write"), gitConfigs.Update)
	authenticated.DELETE("/git-configs/:id", middleware.RequirePerm("git_config:write"), gitConfigs.Delete)
	authenticated.POST("/git-configs/test", middleware.RequirePerm("git_config:write"), gitConfigs.Test)

	authenticated.GET("/dashboard/overview", middleware.RequirePerm("task:read"), dashboard.Overview)
	authenticated.GET("/assets/components/search", middleware.RequirePerm("vuln:read"), assets.Search)
	authenticated.GET("/assets/components/export", middleware.RequirePerm("vuln:read"), assets.Export)
	authenticated.GET("/ai/usage", middleware.RequirePerm("task:read"), ai.Usage)
	authenticated.GET("/tasks", middleware.RequirePerm("task:read"), tasks.List)
	authenticated.POST("/tasks", middleware.RequirePerm("task:create"), tasks.Upload)
	authenticated.POST("/tasks/git", middleware.RequirePerm("task:create"), tasks.CreateGit)
	authenticated.GET("/tasks/:id", middleware.RequirePerm("task:read"), tasks.Detail)
	authenticated.POST("/tasks/:id/start", middleware.RequirePerm("task:execute"), tasks.Start)
	authenticated.POST("/tasks/:id/cancel", middleware.RequirePerm("task:execute"), tasks.Cancel)
	authenticated.DELETE("/tasks/:id", middleware.RequirePerm("task:delete"), tasks.Delete)
	authenticated.GET("/tasks/:id/logs", middleware.RequirePerm("task:read"), tasks.Logs)
	authenticated.GET("/tasks/:id/sbom", middleware.RequirePerm("sbom:export"), tasks.SBOM)
	authenticated.GET("/tasks/:id/reports/excel", middleware.RequirePerm("sbom:export"), reports.Excel)
	authenticated.GET("/tasks/:id/reports/pdf", middleware.RequirePerm("sbom:export"), reports.PDF)
	authenticated.GET("/tasks/:id/events", middleware.RequirePerm("task:read"), tasks.Events)
	authenticated.GET("/tasks/:id/components", middleware.RequirePerm("vuln:read"), vulnerabilities.Components)
	authenticated.GET("/tasks/:id/vulnerabilities", middleware.RequirePerm("vuln:read"), vulnerabilities.List)
	authenticated.GET("/vulnerabilities/:task_vuln_id", middleware.RequirePerm("vuln:read"), vulnerabilities.Detail)
	authenticated.PATCH("/vulnerabilities/:task_vuln_id/triage", middleware.RequirePerm("vuln:triage"), vulnerabilities.Triage)
	authenticated.POST("/vulnerabilities/:task_vuln_id/create-pr", middleware.RequirePerm("vuln:triage"), autoPR.Create)
	authenticated.POST("/vulnerabilities/online-lookup", middleware.RequirePerm("vuln:read"), vulnerabilities.OnlineLookup)
	authenticated.POST("/tasks/:id/ai-summary", middleware.RequirePerm("ai:analyze"), ai.AnalyzeTaskSummary)
	authenticated.POST("/vulnerabilities/:task_vuln_id/ai-analyze", middleware.RequirePerm("ai:analyze"), ai.AnalyzeVulnerability)
	authenticated.GET("/tasks/:id/ai-analyses", middleware.RequirePerm("vuln:read"), ai.List)

	authenticated.GET("/integrations/available", middleware.RequirePerm("task:create"), integrations.Available)
	authenticated.GET("/integrations", middleware.RequirePerm("integration:manage"), integrations.List)
	authenticated.PUT("/integrations/:provider_key", middleware.RequirePerm("integration:manage"), integrations.Update)
	authenticated.POST("/integrations/:provider_key/test", middleware.RequirePerm("integration:manage"), integrations.Test)
	authenticated.GET("/webhooks", middleware.RequirePerm("integration:manage"), webhooks.List)
	authenticated.POST("/webhooks", middleware.RequirePerm("integration:manage"), webhooks.Create)
	authenticated.PUT("/webhooks/:id", middleware.RequirePerm("integration:manage"), webhooks.Update)
	authenticated.DELETE("/webhooks/:id", middleware.RequirePerm("integration:manage"), webhooks.Delete)
	authenticated.POST("/webhooks/:id/test", middleware.RequirePerm("integration:manage"), webhooks.Test)
	authenticated.GET("/audit-logs", middleware.RequirePerm("audit:read"), audits.List)
	return pool
}
