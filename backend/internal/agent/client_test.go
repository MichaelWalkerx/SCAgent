package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLLMClientStreamAndFragmentedToolCalls(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Error("missing bearer credential")
		}
		var request ChatRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || !request.Stream || request.Model != "test-model" {
			t.Errorf("invalid request: %+v, %v", request, err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		chunks := []string{
			`{"choices":[{"delta":{"content":"Hel"}}]}`,
			`{"choices":[{"delta":{"content":"lo","tool_calls":[{"index":0,"id":"call-1","function":{"name":"read_manifest_snippet","arguments":"{\"manifest"}}]}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"_path\":\"pom.xml\"}"}}]}}]}`,
			`{"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":4}}`,
			`[DONE]`,
		}
		for _, chunk := range chunks {
			fmt.Fprintf(w, "data: %s\n\n", chunk)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
		}
	}))
	defer server.Close()
	client := NewLLMClient(LLMConfig{BaseURL: server.URL, Model: "test-model", APIKey: "test-key", Timeout: time.Second})
	var delta string
	response, err := client.Chat(context.Background(), ChatRequest{}, func(value string) { delta += value })
	if err != nil {
		t.Fatal(err)
	}
	if delta != "Hello" || response.Message.Content != "Hello" || response.Usage.PromptTokens != 12 {
		t.Fatalf("unexpected response: %+v, delta %q", response, delta)
	}
	if len(response.Message.ToolCalls) != 1 || response.Message.ToolCalls[0].Function.Arguments != `{"manifest_path":"pom.xml"}` {
		t.Fatalf("fragmented tool call was not reconstructed: %+v", response.Message.ToolCalls)
	}
}

func TestLLMClientJSONAndCompatibilityRetry(t *testing.T) {
	t.Parallel()
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		var request ChatRequest
		_ = json.NewDecoder(r.Body).Decode(&request)
		if request.ResponseFormat != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"{\"risk_verdict\":\"NEEDS_MANUAL\"}"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`)
	}))
	defer server.Close()
	client := NewLLMClient(LLMConfig{BaseURL: server.URL, Model: "test-model"})
	response, err := client.Chat(context.Background(), ChatRequest{ResponseFormat: map[string]interface{}{"type": "json_object"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if requests != 2 || response.Message.Content == "" || response.Usage.CompletionTokens != 2 {
		t.Fatalf("compatibility retry failed: requests=%d response=%+v", requests, response)
	}
}
