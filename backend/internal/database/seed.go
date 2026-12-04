package database

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

type permissionSeed struct {
	Code   string
	Name   string
	Module string
}

type roleSeed struct {
	Code        string
	Name        string
	DataScope   string
	Description string
}

var permissionSeeds = []permissionSeed{
	{"task:read", "查看扫描任务", "task"},
	{"task:create", "创建扫描任务", "task"},
	{"task:execute", "启动或取消扫描", "task"},
	{"task:delete", "删除扫描任务", "task"},
	{"vuln:read", "查看漏洞与组件", "vuln"},
	{"vuln:triage", "处置漏洞", "vuln"},
	{"sbom:export", "导出 SBOM", "vuln"},
	{"ai:analyze", "触发 AI 分析", "ai"},
	{"git_config:read", "查看 Git 凭证", "git_config"},
	{"git_config:write", "管理 Git 凭证", "git_config"},
	{"integration:manage", "管理系统集成", "integration"},
	{"user:manage", "管理用户", "iam"},
	{"dept:manage", "管理部门", "iam"},
	{"role:manage", "管理角色", "iam"},
	{"audit:read", "查看审计日志", "audit"},
}

var roleSeeds = []roleSeed{
	{"super_admin", "超级管理员", "ALL", "拥有全部功能与数据权限"},
	{"sec_admin", "安全管理员", "DEPT_AND_CHILD", "负责本部门及子部门安全治理"},
	{"developer", "研发工程师", "DEPT_ONLY", "负责扫描、漏洞处置与修复"},
	{"auditor", "只读审计员", "ALL", "全公司只读审计视角"},
}

func Seed(ctx context.Context, db *gorm.DB, initialAdminPassword, llmBaseURL, llmModel string) error {
	generatedPassword := ""
	if err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`INSERT INTO departments(id, parent_id, ancestors, name, code)
			VALUES (1, 0, '0', '总公司', 'ROOT') ON CONFLICT (code) DO NOTHING`).Error; err != nil {
			return err
		}
		var rootDeptID int64
		if err := tx.Raw("SELECT id FROM departments WHERE code = 'ROOT'").Scan(&rootDeptID).Error; err != nil {
			return err
		}
		if rootDeptID == 0 {
			return fmt.Errorf("root department seed failed")
		}
		// The root department uses an explicit ID; advance BIGSERIAL as well.
		if err := tx.Exec(`SELECT setval(pg_get_serial_sequence('departments', 'id'), (SELECT MAX(id) FROM departments), true)`).Error; err != nil {
			return fmt.Errorf("align department sequence: %w", err)
		}

		for _, permission := range permissionSeeds {
			if err := tx.Exec(`INSERT INTO permissions(code, name, module) VALUES (?, ?, ?)
				ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name, module = EXCLUDED.module`, permission.Code, permission.Name, permission.Module).Error; err != nil {
				return err
			}
		}
		for _, role := range roleSeeds {
			if err := tx.Exec(`INSERT INTO roles(code, name, data_scope, description, is_system) VALUES (?, ?, ?, ?, TRUE)
				ON CONFLICT (code) DO NOTHING`, role.Code, role.Name, role.DataScope, role.Description).Error; err != nil {
				return err
			}
		}

		rolePermissions := map[string][]string{
			"super_admin": allPermissionCodes(),
			"sec_admin":   permissionCodesExcept("role:manage"),
			"developer":   {"task:read", "task:create", "task:execute", "task:delete", "vuln:read", "vuln:triage", "sbom:export", "ai:analyze", "git_config:read", "git_config:write"},
			"auditor":     {"task:read", "vuln:read", "sbom:export", "audit:read"},
		}
		for roleCode, codes := range rolePermissions {
			if err := bindPermissions(tx, roleCode, codes); err != nil {
				return err
			}
		}

		var adminID int64
		if err := tx.Raw("SELECT id FROM users WHERE username = 'admin'").Scan(&adminID).Error; err != nil {
			return err
		}
		if adminID == 0 {
			password := initialAdminPassword
			if password == "" {
				password = randomPassword()
				generatedPassword = password
			}
			hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
			if err != nil {
				return fmt.Errorf("hash initial admin password: %w", err)
			}
			if err := tx.Raw(`INSERT INTO users(dept_id, username, email, display_name, password_hash)
				VALUES (?, 'admin', 'admin@scagent.local', '系统管理员', ?) RETURNING id`, rootDeptID, string(hash)).Scan(&adminID).Error; err != nil {
				return err
			}
		}
		if err := tx.Exec(`INSERT INTO user_roles(user_id, role_id)
			SELECT ?, id FROM roles WHERE code = 'super_admin' ON CONFLICT DO NOTHING`, adminID).Error; err != nil {
			return err
		}

		integrations := []struct {
			Key     string
			Enabled bool
			Config  map[string]interface{}
		}{
			{"osv", true, map[string]interface{}{"base_url": "https://api.osv.dev", "timeout_sec": 15}},
			{"ghsa", true, map[string]interface{}{"base_url": "https://api.github.com", "timeout_sec": 15}},
			{"snyk", false, map[string]interface{}{"base_url": "https://api.snyk.io", "org_id": "", "timeout_sec": 15}},
			{"llm", false, map[string]interface{}{"base_url": llmBaseURL, "model_name": llmModel, "timeout_sec": 60}},
			{"proxy", false, map[string]interface{}{"proxy_url": "", "proxy_username": "", "apply_vulnerability": true, "apply_ai": true, "timeout_sec": 15}},
		}
		for _, integration := range integrations {
			configJSON, err := json.Marshal(integration.Config)
			if err != nil {
				return err
			}
			if err := tx.Exec(`INSERT INTO system_integrations(provider_key, enabled, config_json)
				VALUES (?, ?, ?) ON CONFLICT (provider_key) DO NOTHING`, integration.Key, integration.Enabled, string(configJSON)).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("seed database: %w", err)
	}
	if generatedPassword != "" {
		slog.Warn("initial administrator created; change this password after first login", "username", "admin", "password", generatedPassword)
	}
	return nil
}

func bindPermissions(tx *gorm.DB, roleCode string, codes []string) error {
	for _, code := range codes {
		if err := tx.Exec(`INSERT INTO role_permissions(role_id, permission_id)
			SELECT r.id, p.id FROM roles r, permissions p WHERE r.code = ? AND p.code = ?
			ON CONFLICT DO NOTHING`, roleCode, code).Error; err != nil {
			return err
		}
	}
	return nil
}

func allPermissionCodes() []string {
	return permissionCodesExcept()
}

func permissionCodesExcept(excluded ...string) []string {
	blocked := make(map[string]struct{}, len(excluded))
	for _, code := range excluded {
		blocked[code] = struct{}{}
	}
	codes := make([]string, 0, len(permissionSeeds))
	for _, permission := range permissionSeeds {
		if _, found := blocked[permission.Code]; !found {
			codes = append(codes, permission.Code)
		}
	}
	return codes
}

func randomPassword() string {
	buffer := make([]byte, 18)
	if _, err := rand.Read(buffer); err != nil {
		panic(fmt.Sprintf("generate random password: %v", err))
	}
	return "SCA-" + base64.RawURLEncoding.EncodeToString(buffer)
}
