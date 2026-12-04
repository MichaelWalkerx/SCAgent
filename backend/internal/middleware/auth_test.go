package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"scagent/backend/internal/model"
)

func TestPrincipalCombinesPermissionsAndBroadestScope(t *testing.T) {
	user := &model.User{Roles: []model.Role{
		{Code: "developer", DataScope: "DEPT_ONLY", Permissions: []model.Permission{{Code: "task:read"}}},
		{Code: "auditor", DataScope: "ALL", Permissions: []model.Permission{{Code: "audit:read"}, {Code: "task:read"}}},
	}}
	principal := NewPrincipal(user)
	if principal.DataScope != "ALL" {
		t.Fatalf("scope = %s, want ALL", principal.DataScope)
	}
	if len(principal.Permissions) != 2 {
		t.Fatalf("permissions = %d, want 2", len(principal.Permissions))
	}
}

func TestRequirePerm(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(principalKey, &Principal{Permissions: map[string]struct{}{"task:read": {}}})
		c.Next()
	})
	router.GET("/allowed", RequirePerm("task:read"), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	router.GET("/denied", RequirePerm("task:delete"), func(c *gin.Context) { c.Status(http.StatusNoContent) })

	for path, expected := range map[string]int{"/allowed": http.StatusNoContent, "/denied": http.StatusForbidden} {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != expected {
			t.Errorf("%s status = %d, want %d", path, recorder.Code, expected)
		}
	}
}
