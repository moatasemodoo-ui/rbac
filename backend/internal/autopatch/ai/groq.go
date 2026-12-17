package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"secplatform/internal/autopatch/patcher"
)

// GroqProvider يتصل بـ Groq عبر واجهة متوافقة مع OpenAI.
type GroqProvider struct {
	apiKey string
	model  string
	client *http.Client
}

func NewGroqProvider(apiKey, model string) *GroqProvider {
	return &GroqProvider{
		apiKey: apiKey,
		model:  model,
		client: &http.Client{Timeout: 8 * time.Second},
	}
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model           string        `json:"model"`
	Messages        []chatMessage `json:"messages"`
	Temperature     float64       `json:"temperature"`
	MaxTokens       int           `json:"max_tokens,omitempty"`
	ReasoningEffort string        `json:"reasoning_effort,omitempty"`
}

type chatChoice struct {
	Message      chatMessage `json:"message"`
	FinishReason string      `json:"finish_reason"`
}

type chatResponse struct {
	Choices []chatChoice `json:"choices"`
}

type hunkJSON struct {
	ID          string `json:"id"`
	StartLine   int    `json:"startLine"`
	EndLine     int    `json:"endLine"`
	Replacement string `json:"replacement"`
}

// buildPrompt يبني نص الرسالة: قائمة الثغرات أولًا، ثم التغذية الراجعة إن وجدت، ثم الكود كاملًا.
func buildPrompt(req Request) string {
	var b strings.Builder
	b.WriteString("Fix these vulnerabilities in the Go code below. Return one hunk per vulnerability.\n\nFindings:\n")
	for _, f := range req.Findings {
		fmt.Fprintf(&b, "- %s at line %d: %s\n", f.ID, f.Line, f.Message)
	}
	if req.Feedback != "" {
		b.WriteString("\nPrevious attempt failed verification:\n")
		b.WriteString(req.Feedback)
		b.WriteString("\nFix the problem above and return corrected hunks.\n")
	}
	b.WriteString("\nCode (each line is prefixed with its line number and a | separator; the numbers are not part of the code):\n")
	for i, line := range strings.Split(req.Code, "\n") {
		fmt.Fprintf(&b, "%d| %s\n", i+1, line)
	}
	return b.String()
}

// extractJSON يزيل أسوار ```json إن وجدت حول الرد، ويعيد النص النظيف.
func extractJSON(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	s = strings.TrimSpace(s)
	start := strings.Index(s, "[")
	end := strings.LastIndex(s, "]")
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return s
}

// decodeHunks يقرأ مصفوفة JSON، أو عدة كائنات JSON متتالية إن أرسلها النموذج دون مصفوفة.
func decodeHunks(content string) ([]hunkJSON, error) {
	var hunks []hunkJSON
	if err := json.Unmarshal([]byte(extractJSON(content)), &hunks); err == nil {
		return hunks, nil
	}
	cleaned := strings.TrimSpace(content)
	cleaned = strings.TrimPrefix(cleaned, "```json")
	cleaned = strings.TrimPrefix(cleaned, "```")
	cleaned = strings.TrimSuffix(cleaned, "```")
	decoder := json.NewDecoder(strings.NewReader(strings.TrimSpace(cleaned)))
	for decoder.More() {
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, err
		}
		raw = bytes.TrimSpace(raw)
		if len(raw) > 0 && raw[0] == '[' {
			var part []hunkJSON
			if err := json.Unmarshal(raw, &part); err != nil {
				return nil, err
			}
			hunks = append(hunks, part...)
		} else {
			var one hunkJSON
			if err := json.Unmarshal(raw, &one); err != nil {
				return nil, err
			}
			hunks = append(hunks, one)
		}
	}
	if len(hunks) == 0 {
		return nil, fmt.Errorf("no hunks in response")
	}
	return hunks, nil
}

// normalizeReplacement يصلح الهروب المزدوج الذي قد يرسله النموذج أحيانًا.
var lineNumberPrefix = regexp.MustCompile(`^\s*\d+\| ?`)

func normalizeReplacement(s string) string {
	s = strings.ReplaceAll(s, "\\n", "\n")
	s = strings.ReplaceAll(s, "\\t", "\t")
	s = strings.ReplaceAll(s, "\\\"", "\"")
	// النموذج قد ينسخ أرقام الأسطر من الرسالة داخل الاستبدال؛ نحذفها.
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = lineNumberPrefix.ReplaceAllString(line, "")
	}
	return strings.Join(lines, "\n")
}

func (g *GroqProvider) GeneratePatch(ctx context.Context, req Request) ([]patcher.Hunk, error) {
	body, err := json.Marshal(chatRequest{
		Model: g.model,
		Messages: []chatMessage{
			{Role: "system", Content: "You fix Go security vulnerabilities. Return ONLY a JSON array of hunks, no other text, no markdown. Each hunk: {\"id\": \"...\", \"startLine\": 1, \"endLine\": 1, \"replacement\": \"...\"}. Lines are 1-based, counted in the original file. Each replacement must be complete Go lines exactly as they should appear in the file. A hunk replaces exactly the lines from startLine to endLine and nothing else: never repeat a line that lies outside that range, never include the closing brace of a function unless endLine is that brace line, and keep braces balanced inside the replacement. If a fix needs more lines than the original range, that is fine: put all the new lines in the replacement. Count startLine and endLine from the numbered code exactly. Never include the line numbers or the | separator in a replacement; replacements are pure Go code. Do not double-escape newlines, tabs, or quotes. Do not delete functions. Do not change function signatures. Preserve existing imports unless a hunk replaces the import block. Use only the Go standard library in patched code. Do not add external imports. Fix guidance: SQL injection use a ? placeholder with the value as a separate argument. Path traversal use filepath.Join and check the final path stays inside the intended directory. Insecure TLS remove InsecureSkipVerify. Weak crypto use crypto/sha256 and crypto/rand from the standard library. Command injection never pass user input to exec.Command; use an allowlist switch with literal arguments, or use a Go standard library function instead of an external command, and remove the os/exec import if it becomes unused."},
			{Role: "user", Content: buildPrompt(req)},
		},
		Temperature:     0,
		MaxTokens:       4000,
		ReasoningEffort: "low",
	})
	if err != nil {
		return nil, fmt.Errorf("ai: marshal request: %w", err)
	}

	req2, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.groq.com/openai/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("ai: build request: %w", err)
	}
	req2.Header.Set("Authorization", "Bearer "+g.apiKey)
	req2.Header.Set("Content-Type", "application/json")

	resp, err := g.client.Do(req2)
	if err != nil {
		return nil, fmt.Errorf("ai: call groq: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("ai: read response: %w", err)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("ai: groq rate limit, wait 30 seconds and try shorter code")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ai: groq status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var decoded chatResponse
	if err := json.Unmarshal(respBody, &decoded); err != nil {
		return nil, fmt.Errorf("ai: decode response: %w", err)
	}
	if len(decoded.Choices) == 0 {
		return nil, fmt.Errorf("ai: groq returned no choices")
	}

	content := strings.TrimSpace(decoded.Choices[0].Message.Content)
	if content == "" {
		if decoded.Choices[0].FinishReason != "" {
			return nil, fmt.Errorf("ai: groq returned empty hunks (finish_reason=%s), try again", decoded.Choices[0].FinishReason)
		}
		return nil, fmt.Errorf("ai: groq returned empty hunks, try again")
	}
	hunksJSON, err := decodeHunks(content)
	if err != nil {
		if decoded.Choices[0].FinishReason != "" {
			return nil, fmt.Errorf("ai: decode hunks (finish_reason=%s): %w", decoded.Choices[0].FinishReason, err)
		}
		return nil, fmt.Errorf("ai: decode hunks: %w", err)
	}

	hunks := make([]patcher.Hunk, 0, len(hunksJSON))
	for _, h := range hunksJSON {
		hunks = append(hunks, patcher.Hunk{
			ID:          h.ID,
			StartLine:   h.StartLine,
			EndLine:     h.EndLine,
			Replacement: normalizeReplacement(h.Replacement),
		})
	}
	return hunks, nil
}
