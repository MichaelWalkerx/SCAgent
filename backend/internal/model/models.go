package model

import (
	"time"

	"gorm.io/gorm"
)

type Department struct {
	ID        int64          `json:"id" gorm:"primaryKey"`
	ParentID  int64          `json:"parent_id"`
	Ancestors string         `json:"ancestors" gorm:"size:512"`
	Name      string         `json:"name" gorm:"size:128"`
	Code      string         `json:"code" gorm:"size:64;unique"`
	SortOrder int            `json:"sort_order"`
	Status    int16          `json:"status"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `json:"-" gorm:"index"`
	Children  []Department   `json:"children,omitempty" gorm:"-"`
}

type User struct {
	ID           int64          `json:"id" gorm:"primaryKey"`
	DeptID       int64          `json:"dept_id"`
	Username     string         `json:"username" gorm:"size:64;unique"`
	Email        string         `json:"email" gorm:"size:128;unique"`
	DisplayName  string         `json:"display_name"`
	PasswordHash string         `json:"-"`
	Status       int16          `json:"status"`
	LastLoginAt  *time.Time     `json:"last_login_at"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
	DeletedAt    gorm.DeletedAt `json:"-" gorm:"index"`
	Department   Department     `json:"department" gorm:"foreignKey:DeptID"`
	Roles        []Role         `json:"roles" gorm:"many2many:user_roles;joinForeignKey:UserID;joinReferences:RoleID"`
}

type Role struct {
	ID          int64          `json:"id" gorm:"primaryKey"`
	Code        string         `json:"code" gorm:"size:64;unique"`
	Name        string         `json:"name" gorm:"size:128"`
	DataScope   string         `json:"data_scope" gorm:"size:32"`
	Description string         `json:"description"`
	IsSystem    bool           `json:"is_system"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `json:"-" gorm:"index"`
	Permissions []Permission   `json:"permissions" gorm:"many2many:role_permissions;joinForeignKey:RoleID;joinReferences:PermissionID"`
}

type Permission struct {
	ID          int64  `json:"id" gorm:"primaryKey"`
	Code        string `json:"code" gorm:"size:64;unique"`
	Name        string `json:"name" gorm:"size:128"`
	Module      string `json:"module" gorm:"size:64"`
	Description string `json:"description"`
}

type GitConfig struct {
	ID              int64          `json:"id" gorm:"primaryKey"`
	DeptID          int64          `json:"dept_id"`
	CreatedBy       int64          `json:"created_by"`
	Name            string         `json:"name" gorm:"size:128"`
	AuthType        string         `json:"auth_type" gorm:"size:32"`
	Username        string         `json:"username"`
	SecretEncrypted string         `json:"-"`
	PassphraseEnc   string         `json:"-"`
	SkipTLSVerify   bool           `json:"skip_tls_verify"`
	HasSecret       bool           `json:"has_secret" gorm:"-"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
	DeletedAt       gorm.DeletedAt `json:"-" gorm:"index"`
}

type ScanTask struct {
	ID               int64          `json:"id" gorm:"primaryKey"`
	TaskNo           string         `json:"task_no" gorm:"unique"`
	Name             string         `json:"name"`
	DeptID           int64          `json:"dept_id"`
	CreatedBy        int64          `json:"created_by"`
	SourceType       string         `json:"source_type"`
	UploadFileName   string         `json:"upload_file_name"`
	UploadFilePath   string         `json:"-"`
	UploadFileSHA256 string         `json:"upload_file_sha256"`
	GitURL           string         `json:"git_url"`
	GitBranch        string         `json:"git_branch"`
	GitCommitSHA     string         `json:"git_commit_sha"`
	GitConfigID      *int64         `json:"git_config_id"`
	Ecosystems       JSONB          `json:"ecosystems" gorm:"type:jsonb"`
	VulnProviders    JSONB          `json:"vuln_providers" gorm:"type:jsonb"`
	EnableAITriage   bool           `json:"enable_ai_triage"`
	Status           string         `json:"status"`
	Progress         int16          `json:"progress"`
	ErrorMessage     string         `json:"error_message"`
	ComponentCount   int            `json:"component_count"`
	VulnTotal        int            `json:"vuln_total"`
	VulnCritical     int            `json:"vuln_critical"`
	VulnHigh         int            `json:"vuln_high"`
	VulnMedium       int            `json:"vuln_medium"`
	VulnLow          int            `json:"vuln_low"`
	SBOMCycloneDX    JSONB          `json:"sbom_cyclonedx" gorm:"column:sbom_cyclonedx;type:jsonb"`
	StartedAt        *time.Time     `json:"started_at"`
	FinishedAt       *time.Time     `json:"finished_at"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
	DeletedAt        gorm.DeletedAt `json:"-" gorm:"index"`
}

type ScanTaskLog struct {
	ID        int64     `json:"id" gorm:"primaryKey"`
	TaskID    int64     `json:"task_id"`
	Level     string    `json:"level"`
	Stage     string    `json:"stage"`
	Message   string    `json:"message"`
	CreatedAt time.Time `json:"created_at"`
}

type TaskComponent struct {
	ID                 int64     `json:"id" gorm:"primaryKey"`
	TaskID             int64     `json:"task_id"`
	Ecosystem          string    `json:"ecosystem"`
	Name               string    `json:"name"`
	Version            string    `json:"version"`
	PURL               string    `json:"purl" gorm:"column:purl"`
	License            string    `json:"license"`
	LicenseRisk        string    `json:"license_risk"`
	HasInstallScript   bool      `json:"has_install_script"`
	IsDirect           bool      `json:"is_direct"`
	ManifestPath       string    `json:"manifest_path"`
	ParentPURL         string    `json:"parent_purl" gorm:"column:parent_purl"`
	DependencyDepth    int16     `json:"dependency_depth"`
	Scope              string    `json:"scope"`
	ResolutionSource   string    `json:"resolution_source"`
	Confidence         float64   `json:"confidence"`
	UnresolvedReason   string    `json:"unresolved_reason"`
	GitCommit          string    `json:"git_commit" gorm:"column:git_commit"`
	VulnerabilityCount int64     `json:"vulnerability_count" gorm:"-"`
	CreatedAt          time.Time `json:"created_at"`
}

type Vulnerability struct {
	ID             int64      `json:"id" gorm:"primaryKey"`
	VulnID         string     `json:"vuln_id" gorm:"unique"`
	Aliases        JSONB      `json:"aliases" gorm:"type:jsonb"`
	Source         string     `json:"source"`
	Title          string     `json:"title"`
	Description    string     `json:"description"`
	Severity       string     `json:"severity"`
	CVSSScore      *float64   `json:"cvss_score"`
	CVSSVector     string     `json:"cvss_vector"`
	CWEIDs         JSONB      `json:"cwe_ids" gorm:"type:jsonb"`
	ReferencesJSON JSONB      `json:"references_json" gorm:"type:jsonb"`
	PublishedAt    *time.Time `json:"published_at"`
	ModifiedAt     *time.Time `json:"modified_at"`
	RawPayload     JSONB      `json:"raw_payload" gorm:"type:jsonb"`
	CachedAt       time.Time  `json:"cached_at"`
}

type TaskVulnerability struct {
	ID              int64         `json:"id" gorm:"primaryKey"`
	TaskID          int64         `json:"task_id"`
	ComponentID     int64         `json:"component_id"`
	VulnerabilityID int64         `json:"vulnerability_id"`
	MatchedProvider string        `json:"matched_provider"`
	AffectedRange   string        `json:"affected_range"`
	FixedVersion    string        `json:"fixed_version"`
	Severity        string        `json:"severity"`
	IsMalware       bool          `json:"is_malware"`
	TriageStatus    string        `json:"triage_status"`
	TriageComment   string        `json:"triage_comment"`
	AssigneeID      *int64        `json:"assignee_id"`
	AssigneeName    string        `json:"assignee_name" gorm:"-"`
	DueDate         *time.Time    `json:"due_date"`
	FixPRURL        string        `json:"fix_pr_url" gorm:"column:fix_pr_url"`
	TriagedBy       *int64        `json:"triaged_by"`
	TriagedAt       *time.Time    `json:"triaged_at"`
	CreatedAt       time.Time     `json:"created_at"`
	Component       TaskComponent `json:"component" gorm:"foreignKey:ComponentID"`
	Vulnerability   Vulnerability `json:"vulnerability" gorm:"foreignKey:VulnerabilityID"`
	LatestAI        *AIAnalysis   `json:"latest_ai,omitempty" gorm:"-"`
}

type AIAnalysis struct {
	ID                  int64     `json:"id" gorm:"primaryKey"`
	TaskID              int64     `json:"task_id"`
	TaskVulnerabilityID *int64    `json:"task_vulnerability_id"`
	AnalysisType        string    `json:"analysis_type"`
	ModelName           string    `json:"model_name"`
	RiskVerdict         string    `json:"risk_verdict"`
	Confidence          *float64  `json:"confidence"`
	Summary             string    `json:"summary"`
	RemediationPlan     string    `json:"remediation_plan"`
	EvidenceJSON        JSONB     `json:"evidence" gorm:"column:evidence_json;type:jsonb"`
	PromptTokens        int       `json:"prompt_tokens"`
	CompletionTokens    int       `json:"completion_tokens"`
	CacheHit            bool      `json:"cache_hit"`
	CreatedBy           *int64    `json:"created_by"`
	CreatedAt           time.Time `json:"created_at"`
}

func (AIAnalysis) TableName() string { return "ai_analyses" }

type AIAnalysisCache struct {
	ID              int64     `json:"id" gorm:"primaryKey"`
	CacheKey        string    `json:"cache_key" gorm:"unique"`
	ModelName       string    `json:"model_name"`
	RiskVerdict     string    `json:"risk_verdict"`
	Confidence      float64   `json:"confidence"`
	Summary         string    `json:"summary"`
	RemediationPlan string    `json:"remediation_plan"`
	EvidenceJSON    JSONB     `json:"evidence" gorm:"column:evidence_json;type:jsonb"`
	HitCount        int       `json:"hit_count"`
	ExpiresAt       time.Time `json:"expires_at"`
	CreatedAt       time.Time `json:"created_at"`
}

func (AIAnalysisCache) TableName() string { return "ai_analysis_cache" }

type TriageKnowledge struct {
	ID          int64          `json:"id" gorm:"primaryKey"`
	DeptID      int64          `json:"dept_id"`
	VulnID      string         `json:"vuln_id"`
	PackageName string         `json:"package_name"`
	VerdictHint string         `json:"verdict_hint"`
	Rationale   string         `json:"rationale"`
	CreatedBy   *int64         `json:"created_by"`
	CreatedAt   time.Time      `json:"created_at"`
	DeletedAt   gorm.DeletedAt `json:"-" gorm:"index"`
}

func (TriageKnowledge) TableName() string { return "triage_knowledge" }

type WebhookConfig struct {
	ID              int64     `json:"id" gorm:"primaryKey"`
	DeptID          int64     `json:"dept_id"`
	Name            string    `json:"name"`
	ChannelType     string    `json:"channel_type"`
	URLEncrypted    string    `json:"-" gorm:"column:url_encrypted"`
	SecretEncrypted string    `json:"-"`
	TriggerEvents   JSONB     `json:"trigger_events" gorm:"type:jsonb"`
	Enabled         bool      `json:"enabled"`
	HasSecret       bool      `json:"has_secret" gorm:"-"`
	CreatedBy       *int64    `json:"created_by"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type APIToken struct {
	ID          int64      `json:"id" gorm:"primaryKey"`
	UserID      int64      `json:"user_id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	TokenHash   string     `json:"-" gorm:"unique"`
	ExpiresAt   *time.Time `json:"expires_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	CreatedAt   time.Time  `json:"created_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
}

func (APIToken) TableName() string { return "api_tokens" }

type SystemIntegration struct {
	ID              int64     `json:"id" gorm:"primaryKey"`
	ProviderKey     string    `json:"provider_key" gorm:"unique"`
	Enabled         bool      `json:"enabled"`
	ConfigJSON      JSONB     `json:"config_json" gorm:"type:jsonb"`
	SecretEncrypted string    `json:"-"`
	HasSecret       bool      `json:"has_secret" gorm:"-"`
	UpdatedBy       *int64    `json:"updated_by"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type AuditLog struct {
	ID         int64     `json:"id" gorm:"primaryKey"`
	UserID     *int64    `json:"user_id"`
	Username   string    `json:"username"`
	Action     string    `json:"action"`
	Resource   string    `json:"resource"`
	ResourceID string    `json:"resource_id"`
	IPAddress  string    `json:"ip_address"`
	DetailJSON JSONB     `json:"detail_json" gorm:"type:jsonb"`
	CreatedAt  time.Time `json:"created_at"`
}
