package matcher

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxyScopeAndCredentialResolution(t *testing.T) {
	t.Parallel()
	integration := LoadedIntegration{Enabled: true, Secret: "proxy-secret", Settings: IntegrationSettings{ProxyURL: "http://proxy.example:8080", ProxyUsername: "alice", ApplyVulnerability: true, ApplyAI: false}}
	if value, err := proxyURLFromIntegration(integration, ProxyTargetAI); err != nil || value != "" {
		t.Fatalf("AI scope is disabled, got %q, %v", value, err)
	}
	value, err := proxyURLFromIntegration(integration, ProxyTargetVulnerability)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host != "proxy.example:8080" || parsed.User.Username() != "alice" {
		t.Fatalf("unexpected proxy URL: %q, %v", value, err)
	}
	if password, ok := parsed.User.Password(); !ok || password != "proxy-secret" {
		t.Fatal("proxy password was not attached")
	}
	integration.Enabled = false
	if value, err := proxyURLFromIntegration(integration, ProxyTargetVulnerability); err != nil || value != "" {
		t.Fatalf("disabled proxy must preserve direct behavior, got %q, %v", value, err)
	}
}

func TestVulnerabilityClientUsesAuthenticatedProxy(t *testing.T) {
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Scheme != "http" || r.URL.Host != "vulnerability.example" || r.URL.Path != "/v1/query" {
			t.Errorf("request did not retain target through proxy: %s", r.URL.String())
		}
		expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:proxy-secret"))
		if r.Header.Get("Proxy-Authorization") != expected {
			t.Error("missing proxy authentication")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	proxyURL.User = url.UserPassword("alice", "proxy-secret")
	client := NewAPIClient("http://vulnerability.example", nil, time.Second, 100, proxyURL.String())
	var output map[string]bool
	if err := client.doJSON(context.Background(), http.MethodGet, "/v1/query", nil, nil, &output); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 || !output["ok"] {
		t.Fatalf("proxy request count = %d, output = %#v", requests.Load(), output)
	}
}
