package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"scagent/backend/internal/api"
	"scagent/backend/internal/config"
	"scagent/backend/internal/database"
	"scagent/backend/migrations"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)
	gin.SetMode(gin.ReleaseMode)

	cfg, err := config.Load()
	if err != nil {
		slog.Error("configuration error", "error", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := database.Open(ctx, cfg.DBDSN)
	if err != nil {
		slog.Error("database error", "error", err)
		os.Exit(1)
	}
	sqlDB, err := db.DB()
	if err != nil {
		slog.Error("database pool error", "error", err)
		os.Exit(1)
	}
	defer sqlDB.Close()
	if err := migrations.Apply(ctx, db); err != nil {
		slog.Error("database migration error", "error", err)
		os.Exit(1)
	}
	if err := database.Seed(ctx, db, cfg.InitAdminPassword, cfg.LLMBaseURL, cfg.LLMModel); err != nil {
		slog.Error("database seed error", "error", err)
		os.Exit(1)
	}

	router := gin.New()
	router.Use(gin.Recovery(), requestLogger())
	pool := api.RegisterRoutes(router, cfg, db)
	if err := pool.Recover(ctx); err != nil {
		slog.Error("scan recovery error", "error", err)
		os.Exit(1)
	}
	pool.Start(ctx, cfg.WorkerConcurrency)

	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		// SSE responses may stay open longer than an ordinary API response.
		// Individual scans, uploads and upstream calls have their own deadlines.
		IdleTimeout: 120 * time.Second,
	}
	go func() {
		slog.Info("SCAgent API listening", "addr", cfg.HTTPAddr, "env", cfg.Env)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("HTTP server failed", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		slog.Error("graceful shutdown failed", "error", err)
	}
	pool.Shutdown()
}

func requestLogger() gin.HandlerFunc {
	return func(c *gin.Context) {
		started := time.Now()
		requestID := c.GetHeader("X-Request-ID")
		if requestID == "" {
			requestID = time.Now().UTC().Format("req_20060102150405.000000000")
		}
		c.Set("request_id", requestID)
		c.Writer.Header().Set("X-Request-ID", requestID)
		c.Next()
		slog.Info("http request",
			"request_id", requestID,
			"method", c.Request.Method,
			"path", c.Request.URL.Path,
			"status", c.Writer.Status(),
			"duration_ms", time.Since(started).Milliseconds(),
			"client_ip", c.ClientIP(),
		)
	}
}
