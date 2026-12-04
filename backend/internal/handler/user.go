package handler

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"scagent/backend/internal/model"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/service"
)

type UserHandler struct {
	db         *gorm.DB
	identities *service.IdentityService
}

func NewUserHandler(db *gorm.DB) *UserHandler {
	return &UserHandler{db: db, identities: service.NewIdentityService(db)}
}

type userView struct {
	ID          int64              `json:"id"`
	DeptID      int64              `json:"dept_id"`
	Username    string             `json:"username"`
	Email       string             `json:"email"`
	DisplayName string             `json:"display_name"`
	Status      int16              `json:"status"`
	LastLoginAt interface{}        `json:"last_login_at"`
	CreatedAt   interface{}        `json:"created_at"`
	UpdatedAt   interface{}        `json:"updated_at"`
	Department  model.Department   `json:"department"`
	Roles       []service.RoleView `json:"roles"`
	RoleIDs     []int64            `json:"role_ids"`
}

func makeUserView(user *model.User) userView {
	base := service.BuildUserView(user)
	roleIDs := make([]int64, 0, len(base.Roles))
	for _, role := range base.Roles {
		roleIDs = append(roleIDs, role.ID)
	}
	return userView{ID: user.ID, DeptID: user.DeptID, Username: user.Username, Email: user.Email, DisplayName: user.DisplayName, Status: user.Status, LastLoginAt: user.LastLoginAt, CreatedAt: user.CreatedAt, UpdatedAt: user.UpdatedAt, Department: user.Department, Roles: base.Roles, RoleIDs: roleIDs}
}

func (h *UserHandler) List(c *gin.Context) {
	page, pageSize := pageParams(c)
	query := h.db.WithContext(c.Request.Context()).Model(&model.User{})
	if deptID, err := strconv.ParseInt(c.Query("dept_id"), 10, 64); err == nil && deptID > 0 {
		query = query.Where("dept_id = ?", deptID)
	}
	if status, err := strconv.Atoi(c.Query("status")); err == nil && (status == 0 || status == 1) {
		query = query.Where("status = ?", status)
	}
	if keyword := required(c.Query("keyword")); keyword != "" {
		like := "%" + keyword + "%"
		query = query.Where("username ILIKE ? OR email ILIKE ? OR display_name ILIKE ?", like, like, like)
	}
	var total int64
	if err := query.Count(&total).Error; writeError(c, err, "") {
		return
	}
	var users []model.User
	if err := query.Preload("Department").Preload("Roles.Permissions").Order("id").Offset((page - 1) * pageSize).Limit(pageSize).Find(&users).Error; writeError(c, err, "") {
		return
	}
	items := make([]userView, 0, len(users))
	for i := range users {
		items = append(items, makeUserView(&users[i]))
	}
	response.OK(c, response.Page{Items: items, Total: total, Page: page, PageSize: pageSize})
}

type userInput struct {
	DeptID      int64   `json:"dept_id"`
	Username    string  `json:"username"`
	Email       string  `json:"email"`
	DisplayName string  `json:"display_name"`
	Password    string  `json:"password"`
	Status      *int16  `json:"status"`
	RoleIDs     []int64 `json:"role_ids"`
}

func (input *userInput) normalize() {
	input.Username = required(input.Username)
	input.Email = strings.ToLower(required(input.Email))
	input.DisplayName = required(input.DisplayName)
	seen := map[int64]bool{}
	unique := input.RoleIDs[:0]
	for _, id := range input.RoleIDs {
		if id > 0 && !seen[id] {
			unique = append(unique, id)
			seen[id] = true
		}
	}
	input.RoleIDs = unique
}

func validateUserInput(input *userInput, creating bool) bool {
	if input.DeptID < 1 || input.Username == "" || input.Email == "" || input.DisplayName == "" || !strings.Contains(input.Email, "@") || len(input.RoleIDs) == 0 {
		return false
	}
	if creating && input.Password != "" && (len(input.Password) < 8 || len(input.Password) > 72) {
		return false
	}
	return input.Status == nil || *input.Status == 0 || *input.Status == 1
}

func (h *UserHandler) Create(c *gin.Context) {
	var input userInput
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "请求格式不正确", nil)
		return
	}
	input.normalize()
	if !validateUserInput(&input, true) {
		response.BadRequest(c, "请填写有效部门、账号、邮箱、姓名、角色；密码须为 8–72 字节", nil)
		return
	}
	generatedPassword := ""
	if input.Password == "" {
		generatedPassword = randomPassword()
		input.Password = generatedPassword
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(c, err, "")
		return
	}
	user := model.User{DeptID: input.DeptID, Username: input.Username, Email: input.Email, DisplayName: input.DisplayName, PasswordHash: string(hash), Status: 1}
	if input.Status != nil {
		user.Status = *input.Status
	}
	err = h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		var dept model.Department
		if err := tx.First(&dept, input.DeptID).Error; err != nil {
			return err
		}
		if err := replaceUserRoles(tx, 0, input.RoleIDs, true); err != nil {
			return err
		}
		if err := tx.Create(&user).Error; err != nil {
			return err
		}
		return replaceUserRoles(tx, user.ID, input.RoleIDs, false)
	})
	if errors.Is(err, response.ErrInvalidOperation) {
		response.BadRequest(c, "一个或多个角色不存在", nil)
		return
	}
	if writeError(c, err, "部门不存在") {
		return
	}
	created, err := h.identities.LoadByID(c.Request.Context(), user.ID)
	if writeError(c, err, "用户不存在") {
		return
	}
	p, _ := principal(c)
	audit(c, h.db, p, "USER_CREATE", "user", strconv.FormatInt(user.ID, 10), map[string]interface{}{"username": user.Username, "dept_id": user.DeptID, "role_ids": input.RoleIDs})
	result := gin.H{"user": makeUserView(created)}
	if generatedPassword != "" {
		result["temporary_password"] = generatedPassword
	}
	response.OK(c, result)
}

func replaceUserRoles(tx *gorm.DB, userID int64, roleIDs []int64, validateOnly bool) error {
	if validateOnly {
		var count int64
		if err := tx.Model(&model.Role{}).Where("id IN ?", roleIDs).Count(&count).Error; err != nil {
			return err
		}
		if count != int64(len(roleIDs)) {
			return response.ErrInvalidOperation
		}
		return nil
	}
	if err := tx.Exec("DELETE FROM user_roles WHERE user_id = ?", userID).Error; err != nil {
		return err
	}
	for _, roleID := range roleIDs {
		if err := tx.Exec("INSERT INTO user_roles(user_id, role_id) VALUES (?, ?)", userID, roleID).Error; err != nil {
			return err
		}
	}
	return nil
}

func (h *UserHandler) Update(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	var input userInput
	if err := c.ShouldBindJSON(&input); err != nil {
		response.BadRequest(c, "请求格式不正确", nil)
		return
	}
	input.normalize()
	if !validateUserInput(&input, false) {
		response.BadRequest(c, "请填写有效部门、账号、邮箱、姓名与角色", nil)
		return
	}
	p, _ := principal(c)
	if p.User.ID == id && input.Status != nil && *input.Status != 1 {
		response.Conflict(c, "不能禁用当前登录账号")
		return
	}
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		var user model.User
		if err := tx.First(&user, id).Error; err != nil {
			return err
		}
		var dept model.Department
		if err := tx.First(&dept, input.DeptID).Error; err != nil {
			return err
		}
		if err := replaceUserRoles(tx, 0, input.RoleIDs, true); err != nil {
			return err
		}
		if err := tx.Model(&user).Updates(map[string]interface{}{"dept_id": input.DeptID, "username": input.Username, "email": input.Email, "display_name": input.DisplayName}).Error; err != nil {
			return err
		}
		if input.Status != nil {
			if err := tx.Model(&user).Update("status", *input.Status).Error; err != nil {
				return err
			}
		}
		return replaceUserRoles(tx, id, input.RoleIDs, false)
	})
	if errors.Is(err, response.ErrInvalidOperation) {
		response.BadRequest(c, "一个或多个角色不存在", nil)
		return
	}
	if writeError(c, err, "用户或部门不存在") {
		return
	}
	updated, err := h.identities.LoadByID(c.Request.Context(), id)
	if writeError(c, err, "用户不存在") {
		return
	}
	audit(c, h.db, p, "USER_UPDATE", "user", strconv.FormatInt(id, 10), map[string]interface{}{"dept_id": input.DeptID, "role_ids": input.RoleIDs, "status": input.Status})
	response.OK(c, makeUserView(updated))
}

func (h *UserHandler) ResetPassword(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	var input struct {
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&input); err != nil && c.Request.ContentLength != 0 {
		response.BadRequest(c, "请求格式不正确", nil)
		return
	}
	password := input.Password
	if password == "" {
		password = randomPassword()
	}
	if len(password) < 8 || len(password) > 72 {
		response.BadRequest(c, "密码长度须为 8–72 字节", nil)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		writeError(c, err, "")
		return
	}
	result := h.db.WithContext(c.Request.Context()).Model(&model.User{}).Where("id = ?", id).Update("password_hash", string(hash))
	if result.Error != nil {
		writeError(c, result.Error, "用户不存在")
		return
	}
	if result.RowsAffected == 0 {
		response.NotFound(c, "用户不存在")
		return
	}
	p, _ := principal(c)
	audit(c, h.db, p, "USER_RESET_PASSWORD", "user", strconv.FormatInt(id, 10), nil)
	response.OK(c, gin.H{"reset": true, "temporary_password": password})
}

func randomPassword() string {
	buffer := make([]byte, 18)
	if _, err := rand.Read(buffer); err != nil {
		panic(err)
	}
	return "SCA-" + base64.RawURLEncoding.EncodeToString(buffer)
}
