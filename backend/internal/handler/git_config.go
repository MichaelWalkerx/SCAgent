package handler

import (
	"errors"
	"strconv"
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

type GitConfigHandler struct {
	db        *gorm.DB
	masterKey string
	git       *service.GitClient
}

func NewGitConfigHandler(db *gorm.DB, masterKey string) *GitConfigHandler {
	return &GitConfigHandler{db: db, masterKey: masterKey, git: service.NewGitClient(masterKey, 30*time.Second)}
}

type gitConfigInput struct {
	Name          string `json:"name"`
	AuthType      string `json:"auth_type"`
	Username      string `json:"username"`
	Secret        string `json:"secret"`
	Passphrase    string `json:"passphrase"`
	SkipTLSVerify bool   `json:"skip_tls_verify"`
	DeptID        *int64 `json:"dept_id"`
}

func validateGitConfigInput(input *gitConfigInput) bool {
	input.Name, input.Username = required(input.Name), required(input.Username)
	if input.Name == "" || len(input.Name) > 128 {
		return false
	}
	switch input.AuthType {
	case "NONE", "HTTP_TOKEN", "HTTP_BASIC", "SSH_KEY":
	default:
		return false
	}
	if input.AuthType != "NONE" && input.AuthType != "SSH_KEY" && input.Username == "" && input.AuthType == "HTTP_BASIC" {
		return false
	}
	return true
}

func (h *GitConfigHandler) List(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	query := repository.ApplyDataScope(h.db.WithContext(c.Request.Context()), p, "git_configs.dept_id", "git_configs.created_by")
	var configs []model.GitConfig
	if err := query.Order("git_configs.id DESC").Find(&configs).Error; writeError(c, err, "") {
		return
	}
	for i := range configs {
		configs[i].HasSecret = configs[i].SecretEncrypted != ""
	}
	response.OK(c, configs)
}

func (h *GitConfigHandler) Create(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	var input gitConfigInput
	if err := c.ShouldBindJSON(&input); err != nil || !validateGitConfigInput(&input) {
		response.BadRequest(c, "请填写有效的凭证名称与认证类型；Basic 认证必须包含用户名", nil)
		return
	}
	if input.AuthType != "NONE" && input.Secret == "" {
		response.BadRequest(c, "该认证类型必须提供密钥", nil)
		return
	}
	deptID := p.User.DeptID
	if input.DeptID != nil {
		deptID = *input.DeptID
	}
	if err := repository.CheckAccess(c.Request.Context(), h.db, p, repository.OwnedResource{DeptID: deptID, CreatedBy: p.User.ID}); writeError(c, err, "部门不存在") {
		return
	}
	var dept model.Department
	if err := h.db.WithContext(c.Request.Context()).First(&dept, deptID).Error; writeError(c, err, "部门不存在") {
		return
	}
	secret, err := secretcrypto.Encrypt(input.Secret, h.masterKey)
	if err != nil {
		writeError(c, err, "")
		return
	}
	passphrase, err := secretcrypto.Encrypt(input.Passphrase, h.masterKey)
	if err != nil {
		writeError(c, err, "")
		return
	}
	config := model.GitConfig{DeptID: deptID, CreatedBy: p.User.ID, Name: input.Name, AuthType: input.AuthType, Username: input.Username, SecretEncrypted: secret, PassphraseEnc: passphrase, SkipTLSVerify: input.SkipTLSVerify}
	if err := h.db.WithContext(c.Request.Context()).Create(&config).Error; writeError(c, err, "") {
		return
	}
	config.HasSecret = config.SecretEncrypted != ""
	audit(c, h.db, p, "GIT_CONFIG_CREATE", "git_config", strconv.FormatInt(config.ID, 10), map[string]interface{}{"name": config.Name, "auth_type": config.AuthType, "dept_id": config.DeptID})
	response.OK(c, config)
}

func (h *GitConfigHandler) load(c *gin.Context, id int64) (*middleware.Principal, *model.GitConfig, bool) {
	p, ok := principal(c)
	if !ok {
		return nil, nil, false
	}
	var config model.GitConfig
	if err := h.db.WithContext(c.Request.Context()).First(&config, id).Error; writeError(c, err, "Git 凭证不存在") {
		return nil, nil, false
	}
	if err := repository.CheckAccess(c.Request.Context(), h.db, p, repository.OwnedResource{ID: config.ID, DeptID: config.DeptID, CreatedBy: config.CreatedBy}); writeError(c, err, "") {
		return nil, nil, false
	}
	return p, &config, true
}

func (h *GitConfigHandler) Update(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	p, config, ok := h.load(c, id)
	if !ok {
		return
	}
	var input gitConfigInput
	if err := c.ShouldBindJSON(&input); err != nil || !validateGitConfigInput(&input) {
		response.BadRequest(c, "请填写有效的凭证名称与认证类型；Basic 认证必须包含用户名", nil)
		return
	}
	updates := map[string]interface{}{"name": input.Name, "auth_type": input.AuthType, "username": input.Username, "skip_tls_verify": input.SkipTLSVerify}
	if input.Secret != "" {
		encrypted, err := secretcrypto.Encrypt(input.Secret, h.masterKey)
		if err != nil {
			writeError(c, err, "")
			return
		}
		updates["secret_encrypted"] = encrypted
	} else if config.SecretEncrypted == "" && input.AuthType != "NONE" {
		response.BadRequest(c, "该认证类型必须提供密钥", nil)
		return
	}
	if input.Passphrase != "" {
		encrypted, err := secretcrypto.Encrypt(input.Passphrase, h.masterKey)
		if err != nil {
			writeError(c, err, "")
			return
		}
		updates["passphrase_enc"] = encrypted
	}
	if err := h.db.WithContext(c.Request.Context()).Model(config).Updates(updates).Error; writeError(c, err, "") {
		return
	}
	audit(c, h.db, p, "GIT_CONFIG_UPDATE", "git_config", strconv.FormatInt(id, 10), map[string]interface{}{"name": input.Name, "auth_type": input.AuthType, "secret_rotated": input.Secret != ""})
	response.OK(c, gin.H{"id": id, "updated": true, "has_secret": config.SecretEncrypted != "" || input.Secret != ""})
}

func (h *GitConfigHandler) Delete(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	p, config, ok := h.load(c, id)
	if !ok {
		return
	}
	var tasks int64
	if err := h.db.WithContext(c.Request.Context()).Model(&model.ScanTask{}).Where("git_config_id = ?", id).Count(&tasks).Error; writeError(c, err, "") {
		return
	}
	if tasks > 0 {
		response.Conflict(c, "该凭证仍被扫描任务引用，无法删除")
		return
	}
	if err := h.db.WithContext(c.Request.Context()).Delete(config).Error; writeError(c, err, "") {
		return
	}
	audit(c, h.db, p, "GIT_CONFIG_DELETE", "git_config", strconv.FormatInt(id, 10), nil)
	response.OK(c, gin.H{"deleted": true})
}

func (h *GitConfigHandler) Test(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	var input struct {
		GitURL      string          `json:"git_url"`
		GitConfigID *int64          `json:"git_config_id"`
		Config      *gitConfigInput `json:"config"`
	}
	if err := c.ShouldBindJSON(&input); err != nil || required(input.GitURL) == "" {
		response.BadRequest(c, "请提供 Git 仓库地址", nil)
		return
	}
	config := model.GitConfig{AuthType: "NONE"}
	if input.GitConfigID != nil {
		_, stored, found := h.load(c, *input.GitConfigID)
		if !found {
			return
		}
		config = *stored
	}
	if input.Config != nil {
		if input.Config.Name == "" {
			input.Config.Name = "连接测试"
		}
		if !validateGitConfigInput(input.Config) {
			response.BadRequest(c, "凭证配置不合法", nil)
			return
		}
		secret, err := secretcrypto.Encrypt(input.Config.Secret, h.masterKey)
		if err != nil {
			writeError(c, err, "")
			return
		}
		passphrase, err := secretcrypto.Encrypt(input.Config.Passphrase, h.masterKey)
		if err != nil {
			writeError(c, err, "")
			return
		}
		config = model.GitConfig{AuthType: input.Config.AuthType, Username: input.Config.Username, SecretEncrypted: secret, PassphraseEnc: passphrase, SkipTLSVerify: input.Config.SkipTLSVerify}
	}
	if err := service.ValidateGitURL(input.GitURL, config.AuthType); err != nil {
		response.BadRequest(c, "仅支持 HTTP(S) 或 SSH Git 地址，地址中不得内嵌账号密码，且认证类型须匹配", nil)
		return
	}
	branches, err := h.git.ListBranches(c.Request.Context(), input.GitURL, &config)
	if err != nil {
		if errors.Is(err, service.ErrInvalidGitRepository) {
			response.BadRequest(c, "Git 地址或认证类型不合法", nil)
		} else {
			response.Upstream(c, "Git 连接失败，请检查地址、网络和凭证")
		}
		return
	}
	audit(c, h.db, p, "GIT_CONFIG_TEST", "git_config", "", map[string]interface{}{"success": true, "branch_count": len(branches)})
	response.OK(c, gin.H{"success": true, "branches": branches})
}
