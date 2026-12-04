package middleware

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"scagent/backend/internal/model"
	tokenauth "scagent/backend/internal/pkg/auth"
	"scagent/backend/internal/pkg/response"
	"scagent/backend/internal/service"
)

const principalKey = "scagent_principal"

type Principal struct {
	User        model.User
	Permissions map[string]struct{}
	DataScope   string
}

func NewPrincipal(user *model.User) *Principal {
	principal := &Principal{User: *user, Permissions: map[string]struct{}{}, DataScope: "SELF_ONLY"}
	for _, role := range user.Roles {
		principal.DataScope = BroadestDataScope(principal.DataScope, role.DataScope)
		for _, permission := range role.Permissions {
			principal.Permissions[permission.Code] = struct{}{}
		}
	}
	return principal
}

func BroadestDataScope(current, candidate string) string {
	rank := map[string]int{"SELF_ONLY": 1, "DEPT_ONLY": 2, "DEPT_AND_CHILD": 3, "ALL": 4}
	if rank[candidate] > rank[current] {
		return candidate
	}
	return current
}

func CurrentPrincipal(c *gin.Context) (*Principal, bool) {
	value, found := c.Get(principalKey)
	if !found {
		return nil, false
	}
	principal, ok := value.(*Principal)
	return principal, ok
}

func JWTAuth(db *gorm.DB, tokens *tokenauth.TokenManager) gin.HandlerFunc {
	identities := service.NewIdentityService(db)
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		parts := strings.SplitN(header, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
			response.Unauthorized(c, "缺少有效的 Bearer Token")
			return
		}
		claims, err := tokens.Validate(parts[1], tokenauth.AccessToken)
		if err != nil {
			response.Unauthorized(c, "Token 无效或已过期")
			return
		}
		user, err := identities.LoadByID(c.Request.Context(), claims.UserID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				response.Unauthorized(c, "用户不存在或已删除")
			} else {
				response.Internal(c, "加载用户身份失败")
			}
			return
		}
		if user.Status != 1 {
			response.Unauthorized(c, "用户已被禁用")
			return
		}
		c.Set(principalKey, NewPrincipal(user))
		c.Next()
	}
}

func RequirePerm(code string) gin.HandlerFunc {
	return func(c *gin.Context) {
		principal, found := CurrentPrincipal(c)
		if !found {
			response.Unauthorized(c, "未登录")
			return
		}
		if _, allowed := principal.Permissions[code]; !allowed {
			response.Error(c, http.StatusForbidden, response.CodePermissionDenied, "缺少所需权限: "+code, nil)
			return
		}
		c.Next()
	}
}
