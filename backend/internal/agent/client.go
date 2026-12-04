package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	nethttp "scagent/backend/internal/pkg/nethttp"
)

type LLMConfig struct {
	BaseURL  string
	Model    string
	APIKey   string
	ProxyURL string
	Timeout  time.Duration
}

type LLMClient struct {
	config LLMConfig
	http   *http.Client
}

func NewLLMClient(config LLMConfig) *LLMClient {
	if config.Timeout <= 0 {
		config.Timeout = 120 * time.Second
	}
	config.BaseURL = strings.TrimRight(config.BaseURL, "/")
	return &LLMClient{config: config, http: nethttp.NewClient(config.Timeout, config.ProxyURL)}
}

type ToolFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
	Arguments   string          `json:"arguments,omitempty"`
}

type ToolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type,omitempty"`
	Function ToolFunction `json:"function"`
}

type ToolSpec struct {
	Type     string       `json:"type"`
	Function ToolFunction `json:"function"`
}

type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	Name       string     `json:"name,omitempty"`
}

type ChatRequest struct {
	Model          string                 `json:"model"`
	Messages       []Message              `json:"messages"`
	Tools          []ToolSpec             `json:"tools,omitempty"`
	ToolChoice     interface{}            `json:"tool_choice,omitempty"`
	Temperature    float64                `json:"temperature"`
	MaxTokens      int                    `json:"max_tokens,omitempty"`
	ResponseFormat map[string]interface{} `json:"response_format,omitempty"`
	Stream         bool                   `json:"stream,omitempty"`
}

type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
}

type ChatResponse struct {
	Message    Message
	Usage      Usage
	RawContent string
}

func (c *LLMClient) Chat(ctx context.Context, request ChatRequest, onDelta func(string)) (*ChatResponse, error) {
	response, err := c.chat(ctx, request, onDelta)
	// Some OpenAI-compatible gateways reject tools combined with json_object.
	// Retry once without that optional hint; the engine still validates the JSON.
	if err != nil && request.ResponseFormat != nil && strings.Contains(err.Error(), "HTTP 400") {
		request.ResponseFormat = nil
		return c.chat(ctx, request, onDelta)
	}
	return response, err
}

func (c *LLMClient) chat(ctx context.Context, request ChatRequest, onDelta func(string)) (*ChatResponse, error) {
	if c.config.BaseURL == "" || c.config.Model == "" {
		return nil, errors.New("LLM base_url and model_name are required")
	}
	request.Model = c.config.Model
	request.Stream = onDelta != nil
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, c.config.BaseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("Accept", "application/json")
	if request.Stream {
		httpRequest.Header.Set("Accept", "text/event-stream")
	}
	if c.config.APIKey != "" {
		httpRequest.Header.Set("Authorization", "Bearer "+c.config.APIKey)
	}
	response, err := c.http.Do(httpRequest)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("LLM API is unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return nil, fmt.Errorf("LLM API returned HTTP %d", response.StatusCode)
	}
	if request.Stream {
		return readSSE(response.Body, onDelta)
	}
	var decoded struct {
		Choices []struct {
			Message Message `json:"message"`
		} `json:"choices"`
		Usage Usage `json:"usage"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode LLM response: %w", err)
	}
	if len(decoded.Choices) == 0 {
		return nil, errors.New("LLM returned no choices")
	}
	return &ChatResponse{Message: decoded.Choices[0].Message, Usage: decoded.Usage, RawContent: decoded.Choices[0].Message.Content}, nil
}

func readSSE(body io.Reader, onDelta func(string)) (*ChatResponse, error) {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	result := &ChatResponse{}
	type toolAccumulator struct {
		id        string
		name      string
		arguments strings.Builder
	}
	tools := map[int]*toolAccumulator{}
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" || data == "[DONE]" {
			continue
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content   string `json:"content"`
					ToolCalls []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
			Usage Usage `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			return nil, fmt.Errorf("decode LLM SSE chunk: %w", err)
		}
		if chunk.Usage.PromptTokens > 0 || chunk.Usage.CompletionTokens > 0 {
			result.Usage = chunk.Usage
		}
		for _, choice := range chunk.Choices {
			if choice.Delta.Content != "" {
				result.RawContent += choice.Delta.Content
				onDelta(choice.Delta.Content)
			}
			for _, call := range choice.Delta.ToolCalls {
				accumulator := tools[call.Index]
				if accumulator == nil {
					accumulator = &toolAccumulator{id: "tool-" + strconv.Itoa(call.Index)}
					tools[call.Index] = accumulator
				}
				if call.ID != "" {
					accumulator.id = call.ID
				}
				if call.Function.Name != "" {
					accumulator.name = call.Function.Name
				}
				accumulator.arguments.WriteString(call.Function.Arguments)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	result.Message.Role = "assistant"
	result.Message.Content = result.RawContent
	for index := 0; index < len(tools); index++ {
		tool := tools[index]
		if tool != nil {
			result.Message.ToolCalls = append(result.Message.ToolCalls, ToolCall{ID: tool.id, Type: "function", Function: ToolFunction{Name: tool.name, Arguments: tool.arguments.String()}})
		}
	}
	return result, nil
}

func (c *LLMClient) Test(ctx context.Context) error {
	_, err := c.Chat(ctx, ChatRequest{Messages: []Message{{Role: "user", Content: "Reply with OK."}}, MaxTokens: 16}, nil)
	return err
}
