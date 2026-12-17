package phishing

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// Available Groq models.
var groqModels = []string{
	"openai/gpt-oss-120b",
	"openai/gpt-oss-20b",
	"qwen/qwen3.8-27b",
}

type groqMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type groqRequest struct {
	Model          string        `json:"model"`
	Messages       []groqMessage `json:"messages"`
	ResponseFormat struct {
		Type string `json:"type"`
	} `json:"response_format"`
}

type groqResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

// Send a request to one Groq model.
func callGroq(ctx context.Context, model, key, email string) (aiVerdict, error) {
	reqBody := groqRequest{
		Model:    model,
		Messages: []groqMessage{{Role: "user", Content: verdictPrompt(email)}},
	}
	reqBody.ResponseFormat.Type = "json_object"

	payload, err := json.Marshal(reqBody)
	if err != nil {
		return aiVerdict{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://api.groq.com/openai/v1/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return aiVerdict{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+key)

	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		return aiVerdict{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return aiVerdict{}, fmt.Errorf("groq %s status: %s", model, resp.Status)
	}

	var gResp groqResponse
	if err := json.NewDecoder(resp.Body).Decode(&gResp); err != nil {
		return aiVerdict{}, err
	}
	if len(gResp.Choices) == 0 {
		return aiVerdict{}, fmt.Errorf("empty groq response from %s", model)
	}

	// Remove code fences if the model adds them.
	text := strings.TrimSpace(gResp.Choices[0].Message.Content)
	text = strings.TrimPrefix(text, "```json")
	text = strings.TrimPrefix(text, "```")
	text = strings.TrimSuffix(text, "```")
	var v aiVerdict
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &v); err != nil {
		return aiVerdict{}, err
	}
	return v, nil
}

// Try Groq models until one succeeds.
func askGroq(ctx context.Context, email string) (aiVerdict, error) {
	key := os.Getenv("GROQ_API_KEY")
	if key == "" {
		return aiVerdict{}, fmt.Errorf("GROQ_API_KEY not set")
	}
	var lastErr error
	for _, model := range groqModels {
		v, err := callGroq(ctx, model, key, email)
		if err == nil {
			return v, nil
		}
		lastErr = err
	}
	return aiVerdict{}, lastErr
}
