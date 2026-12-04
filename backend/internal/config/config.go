package config

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"scagent/backend/internal/scanner/parser/maven"
)

// Config contains all runtime configuration. Secrets are only read from the environment.
type Config struct {
	Env               string
	HTTPAddr          string
	WorkerConcurrency int
	UploadDir         string
	WorkDir           string
	MaxUploadMB       int
	DBDSN             string
	JWTSecret         string
	JWTAccessTTL      time.Duration
	JWTRefreshTTL     time.Duration
	MasterKey         string
	InitAdminPassword string
	GitHubToken       string
	SnykOrgID         string
	SnykToken         string
	LLMBaseURL        string
	LLMModel          string
	LLMAPIKey         string
	Maven             maven.ScanOptions
}

func Load() (*Config, error) {
	mavenOptions := maven.DefaultScanOptions()
	mavenOptions.EnableMvnCLI = envBool("SCAGENT_MAVEN_ENABLE_CLI", mavenOptions.EnableMvnCLI)
	mavenOptions.MvnBinary = envString("SCAGENT_MAVEN_BINARY", mavenOptions.MvnBinary)
	mavenOptions.MvnTimeoutSec = envInt("SCAGENT_MAVEN_TIMEOUT_SEC", mavenOptions.MvnTimeoutSec)
	mavenOptions.SettingsXMLPath = os.Getenv("SCAGENT_MAVEN_SETTINGS_XML")
	mavenOptions.MavenRepoLocal = os.Getenv("SCAGENT_MAVEN_REPO_LOCAL")
	mavenOptions.IncludeTestScope = envBool("SCAGENT_MAVEN_INCLUDE_TEST", mavenOptions.IncludeTestScope)
	mavenOptions.EnableDepsDev = envBool("SCAGENT_MAVEN_ENABLE_DEPS_DEV", mavenOptions.EnableDepsDev)
	mavenOptions.DepsDevBaseURL = envString("SCAGENT_MAVEN_DEPS_DEV_BASE_URL", mavenOptions.DepsDevBaseURL)
	mavenOptions.DepsDevConc = envInt("SCAGENT_MAVEN_DEPS_DEV_CONC", mavenOptions.DepsDevConc)
	mavenOptions.MavenCentralBaseURL = envString("SCAGENT_MAVEN_CENTRAL_BASE_URL", mavenOptions.MavenCentralBaseURL)
	mavenOptions.EnableAIResolve = envBool("SCAGENT_MAVEN_ENABLE_AI_RESOLVE", mavenOptions.EnableAIResolve)
	cfg := &Config{
		Env:               envString("SCAGENT_ENV", "development"),
		HTTPAddr:          envString("SCAGENT_HTTP_ADDR", ":8080"),
		WorkerConcurrency: envInt("SCAGENT_WORKER_CONCURRENCY", 4),
		UploadDir:         envString("SCAGENT_UPLOAD_DIR", "./data/uploads"),
		WorkDir:           envString("SCAGENT_WORK_DIR", "./data/tasks"),
		MaxUploadMB:       envInt("SCAGENT_MAX_UPLOAD_MB", 200),
		DBDSN:             envString("SCAGENT_DB_DSN", "postgres://scagent:scagent_pass@localhost:5432/scagent?sslmode=disable"),
		JWTSecret:         envString("SCAGENT_JWT_SECRET", "change-me-to-32-bytes-random-string"),
		MasterKey:         envString("SCAGENT_MASTER_KEY", "0123456789abcdef0123456789abcdef"),
		InitAdminPassword: os.Getenv("SCAGENT_INIT_ADMIN_PASSWORD"),
		GitHubToken:       os.Getenv("SCAGENT_GITHUB_TOKEN"),
		SnykOrgID:         os.Getenv("SCAGENT_SNYK_ORG_ID"),
		SnykToken:         os.Getenv("SCAGENT_SNYK_TOKEN"),
		LLMBaseURL:        envString("SCAGENT_LLM_BASE_URL", "https://api.openai.com/v1"),
		LLMModel:          envString("SCAGENT_LLM_MODEL", "gpt-4o-mini"),
		LLMAPIKey:         os.Getenv("SCAGENT_LLM_API_KEY"),
		Maven:             mavenOptions,
	}

	var err error
	cfg.JWTAccessTTL, err = envDuration("SCAGENT_JWT_ACCESS_TTL", 2*time.Hour)
	if err != nil {
		return nil, err
	}
	cfg.JWTRefreshTTL, err = envDuration("SCAGENT_JWT_REFRESH_TTL", 7*24*time.Hour)
	if err != nil {
		return nil, err
	}
	if cfg.WorkerConcurrency < 1 || cfg.WorkerConcurrency > 64 {
		return nil, fmt.Errorf("SCAGENT_WORKER_CONCURRENCY must be between 1 and 64")
	}
	if cfg.MaxUploadMB < 1 {
		return nil, fmt.Errorf("SCAGENT_MAX_UPLOAD_MB must be positive")
	}
	if cfg.Maven.MvnTimeoutSec < 1 || cfg.Maven.MvnTimeoutSec > 3600 {
		return nil, fmt.Errorf("SCAGENT_MAVEN_TIMEOUT_SEC must be between 1 and 3600")
	}
	if cfg.Maven.DepsDevConc < 1 || cfg.Maven.DepsDevConc > 64 {
		return nil, fmt.Errorf("SCAGENT_MAVEN_DEPS_DEV_CONC must be between 1 and 64")
	}
	if len(cfg.MasterKey) != 32 {
		return nil, fmt.Errorf("SCAGENT_MASTER_KEY must contain exactly 32 bytes")
	}
	if cfg.Env == "production" && (len(cfg.JWTSecret) < 32 || cfg.JWTSecret == "change-me-to-32-bytes-random-string" || cfg.MasterKey == "0123456789abcdef0123456789abcdef") {
		return nil, fmt.Errorf("production requires non-default secrets of at least 32 bytes")
	}
	if err := os.MkdirAll(cfg.UploadDir, 0o750); err != nil {
		return nil, fmt.Errorf("create upload directory: %w", err)
	}
	if err := os.MkdirAll(cfg.WorkDir, 0o750); err != nil {
		return nil, fmt.Errorf("create work directory: %w", err)
	}
	return cfg, nil
}

func envString(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envBool(key string, fallback bool) bool {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(key)
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", key, err)
	}
	if parsed <= 0 {
		return 0, fmt.Errorf("%s must be positive", key)
	}
	return parsed, nil
}
