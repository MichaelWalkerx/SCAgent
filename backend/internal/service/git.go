package service

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"scagent/backend/internal/model"
	secretcrypto "scagent/backend/internal/pkg/crypto"
)

var ErrInvalidGitRepository = errors.New("unsupported or unsafe git repository URL")

type GitClient struct {
	masterKey string
	timeout   time.Duration
}

func NewGitClient(masterKey string, timeout time.Duration) *GitClient {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &GitClient{masterKey: masterKey, timeout: timeout}
}

func ValidateGitURL(rawURL, authType string) error {
	if rawURL == "" || strings.HasPrefix(rawURL, "-") || strings.ContainsAny(rawURL, "\r\n\x00") {
		return ErrInvalidGitRepository
	}
	parsed, err := url.Parse(rawURL)
	if err == nil && parsed.Scheme != "" {
		if parsed.Hostname() == "" {
			return ErrInvalidGitRepository
		}
		switch parsed.Scheme {
		case "http", "https":
			if authType == "SSH_KEY" || parsed.User != nil {
				return ErrInvalidGitRepository
			}
			return nil
		case "ssh":
			_, hasPassword := parsed.User.Password()
			if authType != "SSH_KEY" || hasPassword {
				return ErrInvalidGitRepository
			}
			return nil
		default:
			return ErrInvalidGitRepository
		}
	}
	if authType == "SSH_KEY" && regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:.+$`).MatchString(rawURL) {
		return nil
	}
	return ErrInvalidGitRepository
}

func (g *GitClient) ListBranches(ctx context.Context, repositoryURL string, config *model.GitConfig) ([]string, error) {
	output, err := g.run(ctx, repositoryURL, config, "ls-remote", "--heads", "--", repositoryURL)
	if err != nil {
		return nil, err
	}
	branches := make([]string, 0)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.HasPrefix(fields[1], "refs/heads/") {
			branches = append(branches, strings.TrimPrefix(fields[1], "refs/heads/"))
		}
	}
	sort.Strings(branches)
	return branches, nil
}

func (g *GitClient) Clone(ctx context.Context, repositoryURL, branch, destination string, config *model.GitConfig) (string, error) {
	if branch == "" || strings.HasPrefix(branch, "-") || strings.ContainsAny(branch, "\r\n\x00") {
		return "", errors.New("invalid git branch")
	}
	if _, err := g.run(ctx, repositoryURL, config, "clone", "--depth", "1", "--single-branch", "--branch", branch, "--", repositoryURL, destination); err != nil {
		return "", err
	}
	output, err := g.run(ctx, repositoryURL, config, "-C", destination, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(output), nil
}

// CloneRevision reproduces the exact source revision used by a scan. A missing
// or unreachable revision is an error: analyzing a newer branch would create
// evidence that does not belong to the stored scan.
func (g *GitClient) CloneRevision(ctx context.Context, repositoryURL, branch, revision, destination string, config *model.GitConfig) (string, error) {
	head, err := g.Clone(ctx, repositoryURL, branch, destination, config)
	if err != nil {
		return "", err
	}
	revision = strings.TrimSpace(revision)
	if revision == "" || strings.EqualFold(head, revision) {
		return head, nil
	}
	if !regexp.MustCompile(`^[0-9a-fA-F]{40}$`).MatchString(revision) {
		return "", errors.New("invalid recorded git commit")
	}
	if _, err := g.run(ctx, repositoryURL, config, "-C", destination, "fetch", "--depth", "1", "origin", revision); err != nil {
		return "", fmt.Errorf("retrieve recorded git commit: %w", err)
	}
	if _, err := g.run(ctx, repositoryURL, config, "-C", destination, "checkout", "--detach", revision); err != nil {
		return "", fmt.Errorf("restore recorded git commit: %w", err)
	}
	actual, err := g.run(ctx, repositoryURL, config, "-C", destination, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	actual = strings.TrimSpace(actual)
	if !strings.EqualFold(actual, revision) {
		return "", errors.New("restored git commit does not match the scan")
	}
	return actual, nil
}

func (g *GitClient) run(ctx context.Context, repositoryURL string, config *model.GitConfig, args ...string) (string, error) {
	if config == nil {
		config = &model.GitConfig{AuthType: "NONE"}
	}
	if err := ValidateGitURL(repositoryURL, config.AuthType); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	gitArgs := []string{"-c", "core.hooksPath=" + os.DevNull, "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never"}
	command := exec.CommandContext(ctx, "git", append(gitArgs, args...)...)
	command.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GCM_INTERACTIVE=never", "GIT_OPTIONAL_LOCKS=0")
	var temporaryDir string
	defer func() {
		if temporaryDir != "" {
			keyPath := filepath.Join(temporaryDir, "id_key")
			if file, err := os.OpenFile(keyPath, os.O_WRONLY, 0); err == nil {
				if info, statErr := file.Stat(); statErr == nil && info.Size() > 0 {
					_, _ = file.WriteAt(make([]byte, info.Size()), 0)
					_ = file.Sync()
				}
				_ = file.Close()
			}
			_ = os.RemoveAll(temporaryDir)
		}
	}()
	if config.SkipTLSVerify {
		command.Args = append(command.Args[:1], append([]string{"-c", "http.sslVerify=false"}, command.Args[1:]...)...)
	}
	switch config.AuthType {
	case "NONE":
	case "HTTP_TOKEN", "HTTP_BASIC":
		secret, err := secretcrypto.Decrypt(config.SecretEncrypted, g.masterKey)
		if err != nil {
			return "", errors.New("unable to decrypt git credential")
		}
		username := config.Username
		if username == "" {
			username = "oauth2"
		}
		if secret == "" {
			return "", errors.New("git credential is empty")
		}
		credential := base64.StdEncoding.EncodeToString([]byte(username + ":" + secret))
		command.Env = append(command.Env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic "+credential)
	case "SSH_KEY":
		privateKey, err := secretcrypto.Decrypt(config.SecretEncrypted, g.masterKey)
		if err != nil {
			return "", errors.New("unable to decrypt git credential")
		}
		passphrase, err := secretcrypto.Decrypt(config.PassphraseEnc, g.masterKey)
		if err != nil {
			return "", errors.New("unable to decrypt git key passphrase")
		}
		temporaryDir, err = os.MkdirTemp("", "scagent-git-")
		if err != nil {
			return "", err
		}
		keyPath := filepath.Join(temporaryDir, "id_key")
		if err := writeSSHKey(keyPath, privateKey, passphrase); err != nil {
			return "", err
		}
		sshCommand := "ssh -i " + strconv.Quote(keyPath) + " -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o BatchMode=yes"
		command.Env = append(command.Env, "GIT_SSH_COMMAND="+sshCommand)
	default:
		return "", errors.New("unsupported git authentication type")
	}
	var stdout bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = nil
	if err := command.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", errors.New("git connection timed out")
		}
		return "", errors.New("git command failed; check repository URL, branch and credentials")
	}
	return stdout.String(), nil
}

func writeSSHKey(path, privateKey, passphrase string) error {
	var raw interface{}
	var err error
	if passphrase != "" {
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase([]byte(privateKey), []byte(passphrase))
	} else {
		raw, err = ssh.ParseRawPrivateKey([]byte(privateKey))
	}
	if err != nil {
		return fmt.Errorf("parse SSH private key: %w", err)
	}
	if passphrase != "" {
		der, err := x509.MarshalPKCS8PrivateKey(raw)
		if err != nil {
			return errors.New("unable to prepare SSH private key")
		}
		privateKey = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	if err := os.WriteFile(path, []byte(privateKey), 0o600); err != nil {
		return errors.New("unable to prepare temporary SSH key")
	}
	return nil
}
