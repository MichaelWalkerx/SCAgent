package service

import (
	"context"
	"sort"

	"gorm.io/gorm"
	"scagent/backend/internal/model"
)

type IdentityService struct {
	db *gorm.DB
}

func NewIdentityService(db *gorm.DB) *IdentityService {
	return &IdentityService{db: db}
}

func (s *IdentityService) LoadByID(ctx context.Context, id int64) (*model.User, error) {
	var user model.User
	err := s.db.WithContext(ctx).Preload("Department").Preload("Roles.Permissions").First(&user, id).Error
	return &user, err
}

func (s *IdentityService) LoadByIdentifier(ctx context.Context, identifier string) (*model.User, error) {
	var user model.User
	err := s.db.WithContext(ctx).Preload("Department").Preload("Roles.Permissions").
		Where("username = ? OR email = ?", identifier, identifier).First(&user).Error
	return &user, err
}

type RoleView struct {
	ID        int64  `json:"id"`
	Code      string `json:"code"`
	Name      string `json:"name"`
	DataScope string `json:"data_scope"`
}

type UserView struct {
	ID          int64            `json:"id"`
	Username    string           `json:"username"`
	Email       string           `json:"email"`
	DisplayName string           `json:"display_name"`
	Department  model.Department `json:"department"`
	Roles       []RoleView       `json:"roles"`
	Permissions []string         `json:"permissions"`
}

func BuildUserView(user *model.User) UserView {
	view := UserView{
		ID: user.ID, Username: user.Username, Email: user.Email, DisplayName: user.DisplayName,
		Department: user.Department, Roles: make([]RoleView, 0, len(user.Roles)), Permissions: []string{},
	}
	permissionSet := map[string]struct{}{}
	for _, role := range user.Roles {
		view.Roles = append(view.Roles, RoleView{ID: role.ID, Code: role.Code, Name: role.Name, DataScope: role.DataScope})
		for _, permission := range role.Permissions {
			permissionSet[permission.Code] = struct{}{}
		}
	}
	for code := range permissionSet {
		view.Permissions = append(view.Permissions, code)
	}
	sort.Strings(view.Permissions)
	return view
}
