package handler

import (
	"testing"

	"scagent/backend/internal/scanner/matcher"
)

func TestNormalizeProxyIntegration(t *testing.T) {
	t.Parallel()
	valid := integrationInput{Enabled: true, Config: matcher.IntegrationSettings{ProxyURL: "socks5://127.0.0.1:1080", ProxyUsername: "alice", ApplyVulnerability: true, ApplyAI: true}}
	if err := normalizeIntegration("proxy", &valid); err != nil {
		t.Fatalf("valid proxy rejected: %v", err)
	}
	if valid.Config.TimeoutSec != 30 {
		t.Fatalf("default timeout = %d", valid.Config.TimeoutSec)
	}
	tests := []struct {
		name  string
		input integrationInput
	}{
		{name: "enabled without URL", input: integrationInput{Enabled: true, Config: matcher.IntegrationSettings{ApplyAI: true}}},
		{name: "enabled without scope", input: integrationInput{Enabled: true, Config: matcher.IntegrationSettings{ProxyURL: "http://127.0.0.1:8080"}}},
		{name: "embedded credentials", input: integrationInput{Enabled: true, Config: matcher.IntegrationSettings{ProxyURL: "http://alice:secret@127.0.0.1:8080", ApplyAI: true}}},
		{name: "unsupported scheme", input: integrationInput{Enabled: true, Config: matcher.IntegrationSettings{ProxyURL: "ftp://127.0.0.1:21", ApplyAI: true}}},
		{name: "proxy path", input: integrationInput{Enabled: true, Config: matcher.IntegrationSettings{ProxyURL: "http://127.0.0.1:8080/path", ApplyAI: true}}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if err := normalizeIntegration("proxy", &test.input); err == nil {
				t.Fatal("invalid proxy configuration was accepted")
			}
		})
	}
	if err := normalizeIntegration("proxy", &integrationInput{}); err != nil {
		t.Fatalf("disabled empty proxy must remain valid: %v", err)
	}
}
