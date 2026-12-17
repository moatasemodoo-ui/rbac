package ai

import (
	"context"
	"testing"

	"secplatform/internal/autopatch/detector"
	"secplatform/internal/autopatch/patcher"
	"secplatform/internal/autopatch/verifier"
)

func TestStubProviderSQLInjection(t *testing.T) {
	code := `package main

func GetUser(id string) {
	db.QueryRow("SELECT name FROM users WHERE id = '" + id + "'")
}`

	findings, err := detector.Detect(code)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	hunks, err := StubProvider{}.GeneratePatch(context.Background(), Request{Code: code, Findings: findings})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(hunks) != 1 {
		t.Fatalf("expected 1 hunk, got %d", len(hunks))
	}
	if hunks[0].StartLine != 4 {
		t.Fatalf("expected hunk at line 4, got %d", hunks[0].StartLine)
	}

	// ربط القطع كلها: طبّق الهَنك بالمحرك، ثم تحقق بالمدقق.
	patched, err := patcher.ApplyHunks(code, hunks)
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if err := verifier.Verify(code, patched, "SQLInjection"); err != nil {
		t.Fatalf("verify rejected the stub patch: %v", err)
	}
}
