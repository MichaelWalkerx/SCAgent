package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"scagent/backend/internal/database"
	"scagent/backend/internal/model"
	tokenauth "scagent/backend/internal/pkg/auth"
	"scagent/backend/migrations"
)

func TestPersonalAccessTokenAuthenticationIntegration(t *testing.T) {
	dsn := os.Getenv("SCAGENT_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SCAGENT_TEST_DB_DSN to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	db, err := database.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := database.Seed(ctx, db, "test-only-password", "http://localhost", "test-model"); err != nil {
		t.Fatal(err)
	}
	var user model.User
	if err := db.Where("username = 'admin'").First(&user).Error; err != nil {
		t.Fatal(err)
	}
	raw, prefix, hash, err := tokenauth.GeneratePersonalAccessToken()
	if err != nil {
		t.Fatal(err)
	}
	token := model.APIToken{UserID: user.ID, Name: "集成验收", TokenPrefix: prefix, TokenHash: hash}
	if err := db.Create(&token).Error; err != nil {
		t.Fatal(err)
	}
	defer db.Delete(&token)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(JWTAuth(db, tokenauth.NewTokenManager("test-only-jwt-secret-32-bytes-long", time.Hour, time.Hour)))
	router.GET("/tasks", RequirePerm("task:read"), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	request := httptest.NewRequest(http.MethodGet, "/tasks", nil)
	request.Header.Set("Authorization", "Bearer "+raw)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("PAT authentication status = %d, body=%s", response.Code, response.Body.String())
	}
	if err := db.Model(&model.APIToken{}).Where("id = ?", token.ID).Update("revoked_at", time.Now()).Error; err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("revoked PAT status = %d", response.Code)
	}
}
