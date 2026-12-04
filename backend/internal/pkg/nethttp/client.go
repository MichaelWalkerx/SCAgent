package nethttp

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ParseProxyURL validates an explicit outbound proxy address. Credentials may
// be attached by the caller after the user-facing configuration is validated.
func ParseProxyURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("代理地址格式无效")
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https" && parsed.Scheme != "socks5") || parsed.Hostname() == "" || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return nil, errors.New("代理地址仅支持 HTTP、HTTPS 或 SOCKS5，且不能包含路径、查询参数或片段")
	}
	return parsed, nil
}

// NewClient preserves Go's environment-proxy behavior when proxyURL is empty.
// An invalid explicit proxy fails the request instead of silently bypassing it.
func NewClient(timeout time.Duration, proxyURL string) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(proxyURL) != "" {
		parsed, err := ParseProxyURL(proxyURL)
		if err != nil {
			transport.Proxy = func(*http.Request) (*url.URL, error) { return nil, err }
		} else {
			transport.Proxy = http.ProxyURL(parsed)
		}
	}
	return &http.Client{Timeout: timeout, Transport: transport}
}
