package matcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/time/rate"
	nethttp "scagent/backend/internal/pkg/nethttp"
)

type APIClient struct {
	baseURL  string
	headers  map[string]string
	client   *http.Client
	limiter  *rate.Limiter
	retries  int
	backoff  time.Duration
	maxBytes int64
}

func NewAPIClient(baseURL string, headers map[string]string, timeout time.Duration, requestsPerSecond float64, proxyURLs ...string) *APIClient {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if requestsPerSecond <= 0 {
		requestsPerSecond = 5
	}
	proxyURL := ""
	if len(proxyURLs) > 0 {
		proxyURL = proxyURLs[0]
	}
	return &APIClient{baseURL: strings.TrimRight(baseURL, "/"), headers: headers, client: nethttp.NewClient(timeout, proxyURL), limiter: rate.NewLimiter(rate.Limit(requestsPerSecond), 5), retries: 2, backoff: 250 * time.Millisecond, maxBytes: 16 << 20}
}

func (c *APIClient) doJSON(ctx context.Context, method, path string, query url.Values, body interface{}, output interface{}) error {
	var payload []byte
	var err error
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	for attempt := 0; attempt <= c.retries; attempt++ {
		if err := c.limiter.Wait(ctx); err != nil {
			return err
		}
		request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		if query != nil {
			request.URL.RawQuery = query.Encode()
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("User-Agent", "SCAgent/1.0")
		for key, value := range c.headers {
			request.Header.Set(key, value)
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := c.client.Do(request)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if attempt == c.retries {
				return errors.New("vulnerability provider is unreachable")
			}
			if err := sleep(ctx, c.backoff*(1<<attempt)); err != nil {
				return err
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, c.maxBytes+1))
		response.Body.Close()
		if readErr != nil {
			return readErr
		}
		if len(data) > int(c.maxBytes) {
			return errors.New("vulnerability provider response is too large")
		}
		if response.StatusCode >= 200 && response.StatusCode < 300 {
			if output == nil || len(data) == 0 {
				return nil
			}
			if err := json.Unmarshal(data, output); err != nil {
				return fmt.Errorf("decode provider response: %w", err)
			}
			return nil
		}
		retryable := response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
		if retryable && attempt < c.retries {
			delay := c.backoff * (1 << attempt)
			if retryAfter, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && retryAfter > 0 {
				delay = time.Duration(retryAfter) * time.Second
				if delay > 30*time.Second {
					delay = 30 * time.Second
				}
			}
			if err := sleep(ctx, delay); err != nil {
				return err
			}
			continue
		}
		return fmt.Errorf("vulnerability provider returned HTTP %d", response.StatusCode)
	}
	return errors.New("vulnerability provider request failed")
}

func sleep(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
