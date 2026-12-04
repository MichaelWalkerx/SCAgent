package config

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	root := t.TempDir()
	t.Setenv("SCAGENT_UPLOAD_DIR", filepath.Join(root, "uploads"))
	t.Setenv("SCAGENT_WORK_DIR", filepath.Join(root, "work"))
	t.Setenv("SCAGENT_MASTER_KEY", "0123456789abcdef0123456789abcdef")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WorkerConcurrency != 4 || cfg.MaxUploadMB != 200 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.JWTAccessTTL != 2*time.Hour || cfg.JWTRefreshTTL != 168*time.Hour {
		t.Fatalf("unexpected token TTLs: %+v", cfg)
	}
	if !cfg.Maven.EnableMvnCLI || !cfg.Maven.EnableDepsDev || !cfg.Maven.EnableAIResolve || cfg.Maven.MvnTimeoutSec != 180 || cfg.Maven.DepsDevConc != 8 {
		t.Fatalf("unexpected Maven defaults: %+v", cfg.Maven)
	}
}

func TestLoadRejectsInvalidConcurrency(t *testing.T) {
	t.Setenv("SCAGENT_WORKER_CONCURRENCY", "0")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid concurrency error")
	}
}
