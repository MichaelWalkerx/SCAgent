package handler

import (
	"errors"
	"sort"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
)

type RoleHandler struct{ db *gorm.DB }

func NewRoleHandler(db *gorm.DB) *RoleHandler { return &RoleHandler{db: db} }

type roleView struct {
	ID              int64    `json:"id"`
	Code            string   `json:"code"`
	Name            string   `json:"name"`
	DataScope       string   `json:"data_scope"`
	Description     string   `json:"description"`
	IsSystem        bool     `json:"is_system"`
	PermissionCodes []string `json:"permission_codes"`
}

func makeRoleView(role *model.Role) roleView {
	codes := make([]string, 0, len(role.Permissions))
	for _, permission := range role.Permissions {
		codes = append(codes, permission.Code)
	}
	sort.Strings(codes)
	return roleView{ID: role.ID, Code: role.Code, Name: role.Name, DataScope: role.DataScope, Description: role.Description, IsSystem: role.IsSystem, PermissionCodes: codes}
}

func (h *RoleHandler) List(c *gin.Context) {
	var roles []model.Role
	if err := h.db.WithContext(c.Request.Context()).Preload("Permissions").Order("id").Find(&roles).Error; writeError(c, err, "") {
		return
	}
	items := make([]roleView, 0, len(roles))
	for i := range roles {
		items = append(items, makeRoleView(&roles[i]))
	}
	response.OK(c, items)
}

// Options exposes only role identity and scope for user assignment. The
// permission matrix remains restricted to role:manage.
func (h *RoleHandler) Options(c *gin.Context) {
	var roles []model.Role
	if err := h.db.WithContext(c.Request.Context()).Order("id").Find(&roles).Error; writeError(c, err, "") {
		return
	}
	items := make([]roleView, 0, len(roles))
	for i := range roles {
		items = append(items, roleView{ID: roles[i].ID, Code: roles[i].Code, Name: roles[i].Name, DataScope: roles[i].DataScope, Description: roles[i].Description, IsSystem: roles[i].IsSystem, PermissionCodes: []string{}})
	}
	response.OK(c, items)
}

type roleInput struct {
	Code          string  `json:"code"`
	Name          string  `json:"name"`
	DataScope     string  `json:"data_scope"`
	Description   string  `json:"description"`
	PermissionIDs []int64 `json:"permission_ids"`
}

func validRoleInput(input *roleInput) bool {
	input.Code, input.Name, input.Description = required(input.Code), required(input.Name), required(input.Description)
	switch input.DataScope {
	case "ALL", "DEPT_AND_CHILD", "DEPT_ONLY", "SELF_ONLY":
	default:
		return false
	}
	if input.Code == "" || input.Name == "" || len(input.PermissionIDs) == 0 {
		return false
	}
	return true
}

func replaceRolePermissions(tx *gorm.DB, roleID int64, ids []int64, validateOnly bool) error {
	seen := map[int64]bool{}
	unique := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			unique = append(unique, id)
		}
	}
	if len(unique) != len(ids) {
		ids = unique
	}
	var count int64
	if err := tx.Model(&model.Permission{}).Where("id IN ?", ids).Count(&count).Error; err != nil {
		return err
	}
	if count != int64(len(ids)) {
		return response.ErrInvalidOperation
	}
	if validateOnly {
		return nil
	}
	if err := tx.Exec("DELETE FROM role_permissions WHERE role_id = ?", roleID).Error; err != nil {
		return err
	}
	for _, permissionID := range ids {
		if err := tx.Exec("INSERT INTO role_permissions(role_id, permission_id) VALUES (?, ?)", roleID, permissionID).Error; err != nil {
			return err
		}
	}
	return nil
}

func (h *RoleHandler) Create(c *gin.Context) {
	var input roleInput
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "请求格式不正确", nil)
		return
	}
	if !validRoleInput(&input) {
		response.BadRequest(c, "角色编码、名称、数据范围和至少一项权限不能为空", nil)
		return
	}
	role := model.Role{Code: input.Code, Name: input.Name, DataScope: input.DataScope, Description: input.Description}
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		if err := replaceRolePermissions(tx, 0, input.PermissionIDs, true); err != nil {
			return err
		}
		if err := tx.Create(&role).Error; err != nil {
			return err
		}
		return replaceRolePermissions(tx, role.ID, input.PermissionIDs, false)
	})
	if errors.Is(err, response.ErrInvalidOperation) {
		response.BadRequest(c, "一个或多个权限不存在", nil)
		return
	}
	if writeError(c, err, "角色不存在") {
		return
	}
	if err := h.db.WithContext(c.Request.Context()).Preload("Permissions").First(&role, role.ID).Error; writeError(c, err, "角色不存在") {
		return
	}
	p, _ := principal(c)
	audit(c, h.db, p, "ROLE_CREATE", "role", strconv.FormatInt(role.ID, 10), map[string]interface{}{"code": role.Code, "permission_ids": input.PermissionIDs})
	response.OK(c, makeRoleView(&role))
}

func (h *RoleHandler) Update(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	var input roleInput
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "请求格式不正确", nil)
		return
	}
	if !validRoleInput(&input) {
		response.BadRequest(c, "角色编码、名称、数据范围和至少一项权限不能为空", nil)
		return
	}
	var role model.Role
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		if err := tx.First(&role, id).Error; err != nil {
			return err
		}
		if role.Code == "super_admin" && (input.Code != "super_admin" || input.DataScope != "ALL") {
			return response.ErrProtectedRole
		}
		if role.IsSystem && input.Code != role.Code {
			return response.ErrProtectedRole
		}
		if role.Code == "super_admin" {
			var permissionCount int64
			if err := tx.Model(&model.Permission{}).Count(&permissionCount).Error; err != nil {
				return err
			}
			if int64(len(input.PermissionIDs)) != permissionCount {
				return response.ErrProtectedRole
			}
		}
		if err := replaceRolePermissions(tx, 0, input.PermissionIDs, true); err != nil {
			return err
		}
		if err := tx.Model(&role).Updates(map[string]interface{}{"code": input.Code, "name": input.Name, "data_scope": input.DataScope, "description": input.Description}).Error; err != nil {
			return err
		}
		return replaceRolePermissions(tx, role.ID, input.PermissionIDs, false)
	})
	if errors.Is(err, response.ErrProtectedRole) {
		response.Conflict(c, "超级管理员核心权限与内置角色编码不可修改")
		return
	}
	if errors.Is(err, response.ErrInvalidOperation) {
		response.BadRequest(c, "一个或多个权限不存在", nil)
		return
	}
	if writeError(c, err, "角色不存在") {
		return
	}
	if err := h.db.WithContext(c.Request.Context()).Preload("Permissions").First(&role, id).Error; writeError(c, err, "角色不存在") {
		return
	}
	p, _ := principal(c)
	audit(c, h.db, p, "ROLE_UPDATE", "role", strconv.FormatInt(id, 10), map[string]interface{}{"data_scope": input.DataScope, "permission_ids": input.PermissionIDs})
	response.OK(c, makeRoleView(&role))
}

func (h *RoleHandler) Permissions(c *gin.Context) {
	var permissions []model.Permission
	if err := h.db.WithContext(c.Request.Context()).Order("module, id").Find(&permissions).Error; writeError(c, err, "") {
		return
	}
	grouped := map[string][]model.Permission{}
	for _, permission := range permissions {
		grouped[permission.Module] = append(grouped[permission.Module], permission)
	}
	response.OK(c, gin.H{"items": permissions, "groups": grouped})
}
