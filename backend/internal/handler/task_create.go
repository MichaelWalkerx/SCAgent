package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/middleware"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/repository"
	"scagent/backend/internal/scanner/worker"
	"scagent/backend/internal/service"
)

type taskOptions struct {
	Ecosystems     []string `json:"ecosystems"`
	VulnProviders  []string `json:"vuln_providers"`
	EnableAITriage bool     `json:"enable_ai_triage"`
	AutoStart      bool     `json:"auto_start"`
}

func normalizeTaskOptions(options *taskOptions) error {
	allowedEcosystems := map[string]bool{"java": true, "maven": true, "gradle": true, "python": true, "pypi": true, "php": true, "composer": true, "go": true, "golang": true, "npm": true, "node": true, "rust": true, "cargo": true, "nuget": true, "dotnet": true, "csharp": true, "cpp": true, "conan": true, "vcpkg": true, "cmake": true}
	allowedProviders := map[string]bool{"osv": true, "ghsa": true, "snyk": true}
	if len(options.Ecosystems) == 0 {
		options.Ecosystems = []string{"java", "python", "php", "go", "npm", "rust", "nuget", "cpp"}
	}
	if len(options.VulnProviders) == 0 {
		options.VulnProviders = []string{"osv"}
	}
	for i, ecosystem := range options.Ecosystems {
		ecosystem = strings.ToLower(required(ecosystem))
		if !allowedEcosystems[ecosystem] {
			return errors.New("不支持的语言生态")
		}
		options.Ecosystems[i] = ecosystem
	}
	for i, provider := range options.VulnProviders {
		provider = strings.ToLower(required(provider))
		if !allowedProviders[provider] {
			return errors.New("不支持的漏洞情报源")
		}
		options.VulnProviders[i] = provider
	}
	return nil
}

func (h *TaskHandler) Upload(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, (int64(h.maxUploadMB)<<20)+(32<<20))
	if err := c.Request.ParseMultipartForm(32 << 20); err != nil {
		response.Error(c, http.StatusBadRequest, response.CodeInvalidUpload, "上传失败：文件过大或 multipart 请求无效", nil)
		return
	}
	file, header, err := c.Request.FormFile("file")
	if err != nil {
		response.Error(c, http.StatusBadRequest, response.CodeInvalidUpload, "请选择源码包或 JAR/WAR/EAR 制品", nil)
		return
	}
	defer file.Close()
	filename := filepath.Base(header.Filename)
	lowerName := strings.ToLower(filename)
	extension := ""
	for _, allowed := range []string{".tar.gz", ".tgz", ".zip", ".jar", ".war", ".ear"} {
		if strings.HasSuffix(lowerName, allowed) {
			extension = allowed
			break
		}
	}
	if extension == "" {
		response.Error(c, http.StatusBadRequest, response.CodeInvalidUpload, "仅支持 .zip、.tar.gz、.tgz、.jar、.war、.ear 文件", nil)
		return
	}
	var options taskOptions
	for _, field := range []struct {
		name   string
		target *[]string
	}{{"ecosystems", &options.Ecosystems}, {"vuln_providers", &options.VulnProviders}} {
		if raw := c.PostForm(field.name); raw != "" {
			if err := json.Unmarshal([]byte(raw), field.target); err != nil {
				response.BadRequest(c, field.name+" 必须是 JSON 数组", nil)
				return
			}
		}
	}
	options.EnableAITriage = c.PostForm("enable_ai_triage") == "true"
	options.AutoStart = c.PostForm("auto_start") == "true"
	if err := normalizeTaskOptions(&options); err != nil {
		response.BadRequest(c, err.Error(), nil)
		return
	}
	storedName := randomFileName() + extension
	storedPath := filepath.Join(h.uploadDir, storedName)
	output, err := os.OpenFile(storedPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		writeError(c, err, "")
		return
	}
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(output, hash), file)
	closeErr := output.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(storedPath)
		response.Error(c, http.StatusBadRequest, response.CodeInvalidUpload, "源码包保存失败或超过上传限制", nil)
		return
	}
	name := required(c.PostForm("name"))
	if name == "" {
		name = strings.TrimSuffix(filename, extension)
	}
	ecosystems, _ := json.Marshal(options.Ecosystems)
	providers, _ := json.Marshal(options.VulnProviders)
	task := model.ScanTask{Name: name, DeptID: p.User.DeptID, CreatedBy: p.User.ID, SourceType: "UPLOAD", UploadFileName: filename, UploadFilePath: storedPath, UploadFileSHA256: hex.EncodeToString(hash.Sum(nil)), Ecosystems: ecosystems, VulnProviders: providers, EnableAITriage: options.EnableAITriage, Status: "PENDING"}
	if err := h.createTask(c, &task); err != nil {
		_ = os.Remove(storedPath)
		writeError(c, err, "")
		return
	}
	h.finishCreate(c, p, &task, options.AutoStart)
}

type gitTaskRequest struct {
	Name           string   `json:"name"`
	GitURL         string   `json:"git_url"`
	GitBranch      string   `json:"git_branch"`
	GitConfigID    *int64   `json:"git_config_id"`
	Ecosystems     []string `json:"ecosystems"`
	VulnProviders  []string `json:"vuln_providers"`
	EnableAITriage bool     `json:"enable_ai_triage"`
	AutoStart      bool     `json:"auto_start"`
}

func (h *TaskHandler) CreateGit(c *gin.Context) {
	p, ok := principal(c)
	if !ok {
		return
	}
	var input gitTaskRequest
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "请求格式不正确", nil)
		return
	}
	input.GitURL, input.Name = required(input.GitURL), required(input.Name)
	input.GitBranch = required(input.GitBranch)
	if input.GitBranch == "" {
		input.GitBranch = "main"
	}
	if input.Name == "" {
		input.Name = strings.TrimSuffix(filepath.Base(input.GitURL), ".git")
	}
	options := taskOptions{Ecosystems: input.Ecosystems, VulnProviders: input.VulnProviders, EnableAITriage: input.EnableAITriage, AutoStart: input.AutoStart}
	if err := normalizeTaskOptions(&options); err != nil {
		response.BadRequest(c, err.Error(), nil)
		return
	}
	if input.GitConfigID != nil {
		var config model.GitConfig
		if err := h.db.WithContext(c.Request.Context()).First(&config, *input.GitConfigID).Error; writeError(c, err, "Git 凭证不存在") {
			return
		}
		if err := repository.CheckAccess(c.Request.Context(), h.db, p, repository.OwnedResource{DeptID: config.DeptID, CreatedBy: config.CreatedBy}); writeError(c, err, "") {
			return
		}
		if err := service.ValidateGitURL(input.GitURL, config.AuthType); err != nil {
			response.BadRequest(c, "Git 地址与凭证认证类型不匹配或包含不安全内容", nil)
			return
		}
	} else if err := service.ValidateGitURL(input.GitURL, "NONE"); err != nil {
		response.BadRequest(c, "Git 地址不合法；私有仓库请先配置凭证", nil)
		return
	}
	ecosystems, _ := json.Marshal(options.Ecosystems)
	providers, _ := json.Marshal(options.VulnProviders)
	task := model.ScanTask{Name: input.Name, DeptID: p.User.DeptID, CreatedBy: p.User.ID, SourceType: "GIT", GitURL: input.GitURL, GitBranch: input.GitBranch, GitConfigID: input.GitConfigID, Ecosystems: ecosystems, VulnProviders: providers, EnableAITriage: options.EnableAITriage, Status: "PENDING"}
	if err := h.createTask(c, &task); writeError(c, err, "") {
		return
	}
	h.finishCreate(c, p, &task, options.AutoStart)
}

func (h *TaskHandler) createTask(c *gin.Context, task *model.ScanTask) error {
	return h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		task.TaskNo = "SCA-" + time.Now().UTC().Format("20060102") + "-" + randomFileName()[:12]
		if err := tx.Create(task).Error; err != nil {
			return err
		}
		task.TaskNo = fmt.Sprintf("SCA-%s-%04d", time.Now().UTC().Format("20060102"), task.ID)
		return tx.Model(task).Update("task_no", task.TaskNo).Error
	})
}

func (h *TaskHandler) finishCreate(c *gin.Context, p *middleware.Principal, task *model.ScanTask, autoStart bool) {
	audit(c, h.db, p, "TASK_CREATE", "task", strconv.FormatInt(task.ID, 10), map[string]interface{}{"task_no": task.TaskNo, "source_type": task.SourceType})
	if autoStart {
		if err := h.pool.Enqueue(c.Request.Context(), task.ID); err != nil {
			writeTaskControlError(c, err)
			return
		}
		task.Status = "QUEUED"
	}
	response.OK(c, task)
}

func writeTaskControlError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, worker.ErrTaskNotStartable), errors.Is(err, worker.ErrTaskNotCancellable):
		response.Conflict(c, "任务当前状态不允许执行该操作")
	default:
		writeError(c, err, "任务不存在")
	}
}

func randomFileName() string {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		panic(err)
	}
	return hex.EncodeToString(data)
}
