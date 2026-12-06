package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"scagent/backend/internal/model"
	secretcrypto "scagent/backend/internal/pkg/crypto"
)

func TestWebhookDeliveryAndRetry(t *testing.T) {
	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt := atomic.AddInt32(&attempts, 1)
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		if attempt < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errcode":0}`))
	}))
	defer server.Close()
	masterKey := strings.Repeat("k", 32)
	encrypted, err := secretcrypto.Encrypt(server.URL, masterKey)
	if err != nil {
		t.Fatal(err)
	}
	notifier := NewNotifier(nil, masterKey)
	notifier.httpClient = server.Client()
	config := model.WebhookConfig{ChannelType: "GENERIC", URLEncrypted: encrypted}
	if err := notifier.SendTest(context.Background(), &config); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&attempts) != 3 {
		t.Fatalf("attempts = %d, expected 3", attempts)
	}
}

func TestWebhookURLValidation(t *testing.T) {
	for _, valid := range []string{"https://hooks.example.test/services/secret", "http://127.0.0.1:8080/hook"} {
		if err := ValidateWebhookURL(valid); err != nil {
			t.Errorf("valid URL rejected: %s: %v", valid, err)
		}
	}
	for _, invalid := range []string{"http://hooks.example.test/hook", "ftp://example.test/hook", "https://user:pass@example.test/hook"} {
		if err := ValidateWebhookURL(invalid); err == nil {
			t.Errorf("unsafe URL accepted: %s", invalid)
		}
	}
}
