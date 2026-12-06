package service

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gorm.io/gorm"
	"scagent/backend/internal/model"
	secretcrypto "scagent/backend/internal/pkg/crypto"
)

var ErrAutoPRPrecondition = errors.New("automatic fix PR preconditions are not satisfied")

type AutoPRService struct {
	db           *gorm.DB
	git          *GitClient
	masterKey    string
	workRoot     string
	httpClient   *http.Client
	APIBaseURLs  map[string]string
	CommitAuthor string
	CommitEmail  string
}

func NewAutoPRService(db *gorm.DB, git *GitClient, masterKey, workRoot string) *AutoPRService {
	return &AutoPRService{db: db, git: git, masterKey: masterKey, workRoot: workRoot, httpClient: &http.Client{Timeout: 45 * time.Second}, APIBaseURLs: map[string]string{}, CommitAuthor: "SCAgent Security Bot", CommitEmail: "scagent-bot@users.noreply.github.com"}
}

func (s *AutoPRService) Create(ctx context.Context, taskVulnerabilityID int64) (string, string, error) {
	var hit model.TaskVulnerability
	if err := s.db.WithContext(ctx).Preload("Component").Preload("Vulnerability").First(&hit, taskVulnerabilityID).Error; err != nil {
		return "", "", err
	}
	var task model.ScanTask
	if err := s.db.WithContext(ctx).First(&task, hit.TaskID).Error; err != nil {
		return "", "", err
	}
	if task.SourceType != "GIT" || task.GitConfigID == nil || hit.FixedVersion == "" {
		return "", "", fmt.Errorf("%w: Git task, credential and fixed version are required", ErrAutoPRPrecondition)
	}
	manifestName := filepath.Base(hit.Component.ManifestPath)
	if manifestName != "pom.xml" && manifestName != "package.json" {
		return "", "", fmt.Errorf("%w: only pom.xml and package.json are supported", ErrAutoPRPrecondition)
	}
	var config model.GitConfig
	if err := s.db.WithContext(ctx).First(&config, *task.GitConfigID).Error; err != nil {
		return "", "", err
	}
	if config.AuthType != "HTTP_TOKEN" && config.AuthType != "HTTP_BASIC" {
		return "", "", fmt.Errorf("%w: an HTTP token is required for pull request API access", ErrAutoPRPrecondition)
	}
	token, err := secretcrypto.Decrypt(config.SecretEncrypted, s.masterKey)
	if err != nil || token == "" {
		return "", "", fmt.Errorf("%w: unable to use the stored API token", ErrAutoPRPrecondition)
	}
	if err := os.MkdirAll(s.workRoot, 0o750); err != nil {
		return "", "", err
	}
	workDir, err := os.MkdirTemp(s.workRoot, "auto-pr-")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(workDir)
	cloneDir := filepath.Join(workDir, "repository")
	if _, err := s.git.Clone(ctx, task.GitURL, task.GitBranch, cloneDir, &config); err != nil {
		return "", "", err
	}
	branch := FixBranchName(hit.Vulnerability.VulnID, time.Now().UTC())
	if _, err := s.git.run(ctx, task.GitURL, &config, "-C", cloneDir, "checkout", "-b", branch); err != nil {
		return "", "", err
	}
	manifestPath := filepath.Join(cloneDir, filepath.FromSlash(hit.Component.ManifestPath))
	relative, err := filepath.Rel(cloneDir, manifestPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return "", "", fmt.Errorf("%w: manifest escapes repository", ErrAutoPRPrecondition)
	}
	original, err := os.ReadFile(manifestPath)
	if err != nil {
		return "", "", err
	}
	updated, err := UpgradeManifest(original, manifestName, hit.Component.Name, hit.Component.Version, hit.FixedVersion)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(manifestPath, updated, 0o600); err != nil {
		return "", "", err
	}
	if _, err := s.git.run(ctx, task.GitURL, &config, "-C", cloneDir, "add", "--", hit.Component.ManifestPath); err != nil {
		return "", "", err
	}
	commitMessage := fmt.Sprintf("fix(security): upgrade %s to %s for %s", hit.Component.Name, hit.FixedVersion, hit.Vulnerability.VulnID)
	if _, err := s.git.run(ctx, task.GitURL, &config, "-C", cloneDir, "-c", "user.name="+s.CommitAuthor, "-c", "user.email="+s.CommitEmail, "commit", "-m", commitMessage); err != nil {
		return "", "", err
	}
	if _, err := s.git.run(ctx, task.GitURL, &config, "-C", cloneDir, "push", "origin", branch); err != nil {
		return "", "", err
	}
	description := s.pullRequestDescription(ctx, &hit, branch)
	prURL, err := s.createPullRequest(ctx, task.GitURL, token, branch, task.GitBranch, commitMessage, description)
	if err != nil {
		return "", branch, err
	}
	if err := s.db.WithContext(ctx).Model(&model.TaskVulnerability{}).Where("id = ?", hit.ID).Update("fix_pr_url", prURL).Error; err != nil {
		return "", branch, err
	}
	return prURL, branch, nil
}

func FixBranchName(vulnerabilityID string, now time.Time) string {
	normalized := regexp.MustCompile(`[^a-zA-Z0-9]+`).ReplaceAllString(strings.ToLower(vulnerabilityID), "-")
	normalized = strings.Trim(normalized, "-")
	if normalized == "" {
		normalized = "security-fix"
	}
	return "scagent/fix-" + normalized + "-" + now.UTC().Format("060102150405")
}

func UpgradeManifest(original []byte, manifestName, componentName, currentVersion, fixedVersion string) ([]byte, error) {
	if strings.TrimSpace(fixedVersion) == "" || strings.ContainsAny(fixedVersion, "\r\n\x00") {
		return nil, fmt.Errorf("%w: fixed version is invalid", ErrAutoPRPrecondition)
	}
	switch manifestName {
	case "pom.xml":
		return upgradePOM(original, componentName, fixedVersion)
	case "package.json":
		return upgradePackageJSON(original, componentName, currentVersion, fixedVersion)
	default:
		return nil, fmt.Errorf("%w: unsupported manifest", ErrAutoPRPrecondition)
	}
}

var pomDependencyPattern = regexp.MustCompile(`(?s)<dependency\b[^>]*>.*?</dependency>`)
var pomVersionPattern = regexp.MustCompile(`(?s)(<version\b[^>]*>\s*)[^<]*(\s*</version>)`)

func upgradePOM(original []byte, componentName, fixedVersion string) ([]byte, error) {
	parts := strings.SplitN(componentName, ":", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("%w: invalid Maven component coordinate", ErrAutoPRPrecondition)
	}
	matched := false
	result := pomDependencyPattern.ReplaceAllFunc(original, func(block []byte) []byte {
		group := strings.TrimSpace(xmlElementText(block, "groupId"))
		artifact := strings.TrimSpace(xmlElementText(block, "artifactId"))
		if group != parts[0] || artifact != parts[1] {
			return block
		}
		location := pomVersionPattern.FindSubmatchIndex(block)
		if location == nil {
			return block
		}
		current := strings.TrimSpace(string(block[location[3]:location[4]]))
		if strings.Contains(current, "${") {
			return block
		}
		matched = true
		updated := make([]byte, 0, len(block)+len(fixedVersion))
		updated = append(updated, block[:location[3]]...)
		updated = append(updated, fixedVersion...)
		updated = append(updated, block[location[4]:]...)
		return updated
	})
	if !matched {
		return nil, fmt.Errorf("%w: no exact Maven dependency version was replaced", ErrAutoPRPrecondition)
	}
	decoder := xml.NewDecoder(bytes.NewReader(result))
	for {
		_, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("updated pom.xml is invalid: %w", err)
		}
	}
	return result, nil
}

func xmlElementText(block []byte, element string) string {
	pattern := regexp.MustCompile(`(?s)<` + element + `\b[^>]*>(.*?)</` + element + `>`)
	matches := pattern.FindSubmatch(block)
	if len(matches) != 2 {
		return ""
	}
	return string(matches[1])
}

func upgradePackageJSON(original []byte, componentName, currentVersion, fixedVersion string) ([]byte, error) {
	var manifest map[string]interface{}
	decoder := json.NewDecoder(bytes.NewReader(original))
	decoder.UseNumber()
	if err := decoder.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("package.json is invalid: %w", err)
	}
	sections := []string{"dependencies", "devDependencies", "optionalDependencies"}
	matched := false
	for _, section := range sections {
		dependencies, ok := manifest[section].(map[string]interface{})
		if !ok {
			continue
		}
		value, ok := dependencies[componentName].(string)
		if !ok {
			continue
		}
		if currentVersion != "" && value != currentVersion {
			return nil, fmt.Errorf("%w: package.json version differs from the scanned version", ErrAutoPRPrecondition)
		}
		matched = true
	}
	if !matched {
		return nil, fmt.Errorf("%w: target package is not declared in package.json", ErrAutoPRPrecondition)
	}
	quotedName := regexp.QuoteMeta(componentName)
	quotedVersion := regexp.QuoteMeta(currentVersion)
	pattern := regexp.MustCompile(`("` + quotedName + `"\s*:\s*)"` + quotedVersion + `"`)
	result := pattern.ReplaceAll(original, []byte(`${1}"`+fixedVersion+`"`))
	var validation map[string]interface{}
	if err := json.Unmarshal(result, &validation); err != nil {
		return nil, fmt.Errorf("updated package.json is invalid: %w", err)
	}
	for _, section := range sections {
		dependencies, ok := validation[section].(map[string]interface{})
		if !ok {
			continue
		}
		if _, found := dependencies[componentName]; found && dependencies[componentName] != fixedVersion {
			return nil, fmt.Errorf("updated package.json did not retain the expected fixed version")
		}
	}
	return result, nil
}

func (s *AutoPRService) pullRequestDescription(ctx context.Context, hit *model.TaskVulnerability, branch string) string {
	verdict := "尚未进行 AI 研判"
	var analysis model.AIAnalysis
	if err := s.db.WithContext(ctx).Where("task_vulnerability_id = ?", hit.ID).Order("created_at DESC, id DESC").First(&analysis).Error; err == nil {
		verdict = analysis.RiskVerdict + "\n\n" + analysis.Summary
	}
	cvss := "未知"
	if hit.Vulnerability.CVSSScore != nil {
		cvss = fmt.Sprintf("%.1f", *hit.Vulnerability.CVSSScore)
	}
	return fmt.Sprintf("## SCAgent 安全修复\n\n- 漏洞：%s\n- 组件：%s\n- 当前版本：%s\n- 修复版本：%s\n- CVSS：%s\n\n### AI 可达性初筛\n\n%s\n\n### 回滚说明\n\n可通过回滚分支 `%s` 中的依赖版本提交撤销本次修复；合并前请执行完整回归测试。\n", hit.Vulnerability.VulnID, hit.Component.Name, hit.Component.Version, hit.FixedVersion, cvss, verdict, branch)
}

func (s *AutoPRService) createPullRequest(ctx context.Context, repositoryURL, token, sourceBranch, targetBranch, title, description string) (string, error) {
	parsed, err := url.Parse(repositoryURL)
	if err != nil || parsed.Hostname() == "" {
		return "", ErrInvalidGitRepository
	}
	host := strings.ToLower(parsed.Hostname())
	projectPath := strings.TrimSuffix(strings.Trim(parsed.Path, "/"), ".git")
	pieces := strings.Split(projectPath, "/")
	if len(pieces) < 2 {
		return "", fmt.Errorf("%w: unable to determine repository owner", ErrAutoPRPrecondition)
	}
	platform := "gitlab"
	if host == "github.com" || strings.Contains(host, "github") {
		platform = "github"
	} else if host == "gitee.com" || strings.Contains(host, "gitee") {
		platform = "gitee"
	}
	baseURL := s.APIBaseURLs[platform]
	if baseURL == "" {
		switch platform {
		case "github":
			baseURL = "https://api.github.com"
			if host != "github.com" {
				baseURL = "https://" + host + "/api/v3"
			}
		case "gitee":
			baseURL = "https://gitee.com/api/v5"
		default:
			baseURL = "https://" + host + "/api/v4"
		}
	}
	baseURL = strings.TrimRight(baseURL, "/")
	var endpoint string
	payload := map[string]interface{}{}
	headers := map[string]string{"Content-Type": "application/json", "Accept": "application/json"}
	switch platform {
	case "github":
		endpoint = "/repos/" + projectPath + "/pulls"
		payload = map[string]interface{}{"title": title, "head": sourceBranch, "base": targetBranch, "body": description}
		headers["Authorization"] = "Bearer " + token
	case "gitee":
		endpoint = "/repos/" + projectPath + "/pulls"
		payload = map[string]interface{}{"title": title, "head": sourceBranch, "base": targetBranch, "body": description, "access_token": token}
	default:
		endpoint = "/projects/" + url.PathEscape(projectPath) + "/merge_requests"
		payload = map[string]interface{}{"title": title, "source_branch": sourceBranch, "target_branch": targetBranch, "description": description}
		headers["PRIVATE-TOKEN"] = token
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	response, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return "", fmt.Errorf("pull request API returned HTTP %d", response.StatusCode)
	}
	var decoded struct {
		HTMLURL string `json:"html_url"`
		WebURL  string `json:"web_url"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&decoded); err != nil {
		return "", err
	}
	if decoded.HTMLURL != "" {
		return decoded.HTMLURL, nil
	}
	if decoded.WebURL != "" {
		return decoded.WebURL, nil
	}
	return "", errors.New("pull request API returned no URL")
}
