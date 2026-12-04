package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestLLMClientUsesConfiguredProxy(t *testing.T) {
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Scheme != "http" || r.URL.Host != "llm.example" || r.URL.Path != "/v1/chat/completions" {
			t.Errorf("request did not retain AI target through proxy: %s", r.URL.String())
		}
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Error("missing AI credential")
		}
		var payload ChatRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.Model != "test-model" {
			t.Errorf("invalid proxied AI request: %#v, %v", payload, err)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"proxied"}}],"usage":{"prompt_tokens":2,"completion_tokens":1}}`)
	}))
	defer proxy.Close()
	client := NewLLMClient(LLMConfig{BaseURL: "http://llm.example/v1", Model: "test-model", APIKey: "test-key", ProxyURL: proxy.URL, Timeout: time.Second})
	response, err := client.Chat(context.Background(), ChatRequest{Messages: []Message{{Role: "user", Content: "test"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 || response.Message.Content != "proxied" || response.Usage.PromptTokens != 2 {
		t.Fatalf("proxy request count = %d, response = %#v", requests.Load(), response)
	}
}
