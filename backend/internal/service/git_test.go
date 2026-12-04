package service

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"scagent/backend/internal/model"
)

func TestValidateGitURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, repository, auth string
		valid                  bool
	}{
		{"https", "https://git.example.com/team/project.git", "HTTP_TOKEN", true},
		{"basic", "http://git.example.com/team/project.git", "HTTP_BASIC", true},
		{"ssh URL", "ssh://git@git.example.com/team/project.git", "SSH_KEY", true},
		{"scp syntax", "git@git.example.com:team/project.git", "SSH_KEY", true},
		{"embedded credential", "https://user:secret@git.example.com/a.git", "HTTP_TOKEN", false},
		{"file exfiltration", "file:///etc/passwd", "NONE", false},
		{"option injection", "-oProxyCommand=calc", "NONE", false},
		{"newline injection", "https://example.com/a.git\nGIT_CONFIG", "NONE", false},
		{"mismatched authentication", "https://git.example.com/a.git", "SSH_KEY", false},
		{"unauthenticated SSH", "ssh://git@git.example.com/a.git", "NONE", false},
		{"local path", "C:\\repo.git", "NONE", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateGitURL(tt.repository, tt.auth)
			if (err == nil) != tt.valid {
				t.Fatalf("ValidateGitURL() error = %v, valid = %v", err, tt.valid)
			}
		})
	}
}

func TestGitClientUsesEncryptedCredentialWithoutLeakingIt(t *testing.T) {
	t.Parallel()
	client := NewGitClient("0123456789abcdef0123456789abcdef", 20*time.Millisecond)
	_, err := client.ListBranches(context.Background(), "https://user:super-secret@example.com/repo.git", &model.GitConfig{AuthType: "NONE"})
	if err == nil || strings.Contains(err.Error(), "super-secret") {
		t.Fatalf("unsafe URL should fail without exposing secrets: %v", err)
	}
}

func TestWriteSSHKeyWithPassphrase(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.MarshalPKCS8PrivateKey(key); err != nil {
		t.Fatal(err)
	}
	encrypted, err := ssh.MarshalPrivateKeyWithPassphrase(key, "test", []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_key")
	if err := writeSSHKey(path, string(pem.EncodeToMemory(encrypted)), "correct horse"); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.ParsePrivateKey(written); err != nil {
		t.Fatalf("decrypted key should be usable: %v", err)
	}
}
