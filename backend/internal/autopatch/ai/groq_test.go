package ai

import (
	"context"
	"os"
	"strings"
	"testing"

	"secplatform/internal/autopatch/detector"
	"secplatform/internal/autopatch/patcher"
	"secplatform/internal/autopatch/verifier"
)

func TestGroqProviderSQLInjection(t *testing.T) {
	key := os.Getenv("GROQ_API_KEY")
	if key == "" {
		t.Skip("GROQ_API_KEY not set, skipping live Groq test")
	}

	code := `package main

func GetUser(id string) {
	db.QueryRow("SELECT name FROM users WHERE id = '" + id + "'")
}`

	findings, err := detector.Detect(code)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	provider := NewGroqProvider(key, "openai/gpt-oss-120b")
	hunks, err := provider.GeneratePatch(context.Background(), Request{Code: code, Findings: findings})
	if err != nil {
		t.Fatalf("groq call failed: %v", err)
	}
	if len(hunks) == 0 {
		t.Fatalf("expected at least 1 hunk, got 0")
	}

	patched, err := patcher.ApplyHunks(code, hunks)
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if err := verifier.Verify(code, patched, "SQLInjection"); err != nil {
		t.Fatalf("verify rejected the groq patch: %v", err)
	}
}

func TestBuildPromptNumbersLines(t *testing.T) {
	prompt := buildPrompt(Request{Code: "package main\n\nfunc main() {}"})
	if !strings.Contains(prompt, "1| package main") {
		t.Fatalf("prompt missing numbered first line:\n%s", prompt)
	}
	if !strings.Contains(prompt, "3| func main() {}") {
		t.Fatalf("prompt missing numbered third line:\n%s", prompt)
	}
}

func TestNormalizeReplacementStripsLineNumbers(t *testing.T) {
	got := normalizeReplacement("3| import (\n4| \t\"os\"\n5| )")
	want := "import (\n\t\"os\"\n)"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
