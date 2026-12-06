package service

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"scagent/backend/internal/model"
	secretcrypto "scagent/backend/internal/pkg/crypto"
	nethttp "scagent/backend/internal/pkg/nethttp"
)

type WebhookMessage struct {
	Event        string
	TaskID       int64
	TaskNo       string
	TaskName     string
	Status       string
	Critical     int
	High         int
	TopReachable []string
	DetailsURL   string
}

type Notifier struct {
	db            *gorm.DB
	masterKey     string
	httpClient    *http.Client
	publicBaseURL string
}

func NewNotifier(db *gorm.DB, masterKey string) *Notifier {
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("SCAGENT_PUBLIC_BASE_URL")), "/")
	if baseURL == "" {
		baseURL = "http://localhost:3000"
	}
	return &Notifier{db: db, masterKey: masterKey, httpClient: nethttp.NewClient(15*time.Second, ""), publicBaseURL: baseURL}
}

func ValidateWebhookURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("Webhook URL 格式不安全")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return errors.New("Webhook URL 仅支持 HTTP 或 HTTPS")
	}
	if parsed.Scheme == "http" && parsed.Hostname() != "localhost" && parsed.Hostname() != "127.0.0.1" && parsed.Hostname() != "::1" {
		return errors.New("非本机 Webhook 必须使用 HTTPS")
	}
	return nil
}

func MaskWebhookURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "***"
	}
	return parsed.Scheme + "://" + parsed.Host + "/***"
}

func (n *Notifier) SendTest(ctx context.Context, config *model.WebhookConfig) error {
	message := WebhookMessage{Event: "TEST", TaskID: 0, TaskNo: "SCAGENT-TEST", TaskName: "SCAgent Webhook 连通性测试", Status: "SUCCESS", DetailsURL: n.publicBaseURL}
	return n.sendWithRetry(ctx, config, message)
}

func (n *Notifier) ScanCompleted(ctx context.Context, taskID int64) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var task model.ScanTask
	if err := n.db.WithContext(ctx).First(&task, taskID).Error; err != nil {
		slog.Error("load task for webhook", "task_id", taskID, "error", err)
		return
	}
	message, err := n.taskMessage(ctx, "SCAN_COMPLETED", &task)
	if err != nil {
		slog.Error("build scan webhook", "task_id", taskID, "error", err)
		return
	}
	n.notifyTaskConfigs(ctx, &task, message)
}

func (n *Notifier) NotifyCriticalReachable(ctx context.Context, taskID, taskVulnerabilityID int64) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var task model.ScanTask
	if err := n.db.WithContext(ctx).First(&task, taskID).Error; err != nil {
		return
	}
	var hit model.TaskVulnerability
	if err := n.db.WithContext(ctx).Preload("Component").Preload("Vulnerability").First(&hit, taskVulnerabilityID).Error; err != nil {
		return
	}
	message, err := n.taskMessage(ctx, "CRITICAL_REACHABLE", &task)
	if err != nil {
		return
	}
	entry := hit.Vulnerability.VulnID + " " + hit.Component.Name + " " + hit.Component.Version
	found := false
	for _, existing := range message.TopReachable {
		if existing == entry {
			found = true
		}
	}
	if !found {
		message.TopReachable = append([]string{entry}, message.TopReachable...)
	}
	if len(message.TopReachable) > 3 {
		message.TopReachable = message.TopReachable[:3]
	}
	n.notifyTaskConfigs(ctx, &task, message)
}

func (n *Notifier) taskMessage(ctx context.Context, event string, task *model.ScanTask) (WebhookMessage, error) {
	message := WebhookMessage{Event: event, TaskID: task.ID, TaskNo: task.TaskNo, TaskName: task.Name, Status: task.Status, Critical: task.VulnCritical, High: task.VulnHigh, DetailsURL: n.publicBaseURL + "/tasks/" + strconv.FormatInt(task.ID, 10)}
	var analyses []model.AIAnalysis
	if err := n.db.WithContext(ctx).Table("ai_analyses").Select("ai_analyses.*").Joins("JOIN task_vulnerabilities ON task_vulnerabilities.id = ai_analyses.task_vulnerability_id").Where("ai_analyses.task_id = ? AND ai_analyses.risk_verdict = 'REACHABLE' AND task_vulnerabilities.severity = 'CRITICAL'", task.ID).Order("ai_analyses.created_at DESC").Limit(3).Find(&analyses).Error; err != nil {
		return message, err
	}
	for _, analysis := range analyses {
		if analysis.TaskVulnerabilityID == nil {
			continue
		}
		var hit model.TaskVulnerability
		if err := n.db.WithContext(ctx).Preload("Component").Preload("Vulnerability").First(&hit, *analysis.TaskVulnerabilityID).Error; err == nil {
			message.TopReachable = append(message.TopReachable, hit.Vulnerability.VulnID+" "+hit.Component.Name+" "+hit.Component.Version)
		}
	}
	return message, nil
}

func (n *Notifier) notifyTaskConfigs(ctx context.Context, task *model.ScanTask, message WebhookMessage) {
	encodedEvent, _ := json.Marshal([]string{message.Event})
	var configs []model.WebhookConfig
	if err := n.db.WithContext(ctx).Where("dept_id = ? AND enabled = TRUE AND trigger_events @> ?", task.DeptID, string(encodedEvent)).Find(&configs).Error; err != nil {
		slog.Error("load webhook configurations", "task_id", task.ID, "error", err)
		return
	}
	for index := range configs {
		if err := n.sendWithRetry(ctx, &configs[index], message); err != nil {
			slog.Error("webhook delivery failed", "webhook_id", configs[index].ID, "event", message.Event, "error", err)
		}
	}
}

func (n *Notifier) sendWithRetry(ctx context.Context, config *model.WebhookConfig, message WebhookMessage) error {
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
			}
		}
		last = n.send(ctx, config, message)
		if last == nil {
			return nil
		}
	}
	return last
}

func (n *Notifier) send(ctx context.Context, config *model.WebhookConfig, message WebhookMessage) error {
	target, err := secretcrypto.Decrypt(config.URLEncrypted, n.masterKey)
	if err != nil {
		return errors.New("无法解密 Webhook URL")
	}
	if err := ValidateWebhookURL(target); err != nil {
		return err
	}
	secret, err := secretcrypto.Decrypt(config.SecretEncrypted, n.masterKey)
	if err != nil {
		return errors.New("无法解密 Webhook 加签密钥")
	}
	if config.ChannelType == "DINGTALK" && secret != "" {
		timestamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(timestamp + "\n" + secret))
		signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		parsed, _ := url.Parse(target)
		query := parsed.Query()
		query.Set("timestamp", timestamp)
		query.Set("sign", signature)
		parsed.RawQuery = query.Encode()
		target = parsed.String()
	}
	payload := webhookPayload(config.ChannelType, message)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := n.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return fmt.Errorf("Webhook 返回 HTTP %d", response.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	return nil
}

func webhookPayload(channel string, message WebhookMessage) map[string]interface{} {
	title := "SCAgent 扫描完成通知"
	if message.Event == "CRITICAL_REACHABLE" {
		title = "SCAgent 严重可达漏洞告警"
	} else if message.Event == "TEST" {
		title = "SCAgent Webhook 测试"
	}
	text := fmt.Sprintf("**%s**\n任务：%s（%s）\n严重：%d；高危：%d", title, message.TaskName, message.TaskNo, message.Critical, message.High)
	if len(message.TopReachable) > 0 {
		text += "\n可达漏洞 Top：\n- " + strings.Join(message.TopReachable, "\n- ")
	}
	text += "\n[查看任务结果](" + message.DetailsURL + ")"
	switch channel {
	case "FEISHU":
		return map[string]interface{}{"msg_type": "interactive", "card": map[string]interface{}{"header": map[string]interface{}{"title": map[string]string{"tag": "plain_text", "content": title}}, "elements": []interface{}{map[string]interface{}{"tag": "div", "text": map[string]string{"tag": "lark_md", "content": text}}}}}
	case "WECOM":
		return map[string]interface{}{"msgtype": "markdown", "markdown": map[string]string{"content": text}}
	case "DINGTALK":
		return map[string]interface{}{"msgtype": "markdown", "markdown": map[string]string{"title": title, "text": text}}
	default:
		return map[string]interface{}{"event": message.Event, "task_id": message.TaskID, "task_no": message.TaskNo, "task_name": message.TaskName, "status": message.Status, "critical": message.Critical, "high": message.High, "top_reachable": message.TopReachable, "details_url": message.DetailsURL, "text": text}
	}
}
