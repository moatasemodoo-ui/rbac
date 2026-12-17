package deploycheck

import (
	"context"
	"net/http"
	"strings"
	"time"
)

const maxContentBytes = 200 << 10
const maxContentLines = 4000
const maxFilenameLen = 120

var validKinds = map[string]bool{
	"auto": true, "dockerfile": true, "env": true, "go": true,
	"js": true, "diff": true, "config": true,
}

// ValidationError describes a rejected request in the same shape the
// platform's unified error format needs (status + code + message).
type ValidationError struct {
	Status  int
	Code    string
	Message string
}

// Validate applies the deploy-checker input contract (kind, filename, size)
// and returns the request with the default kind filled in. HTTP concerns
// (method, body cap, JSON decoding, auth) live in the platform API layer.
func Validate(req AnalyzeRequest) (AnalyzeRequest, *ValidationError) {
	if len(req.Filename) > maxFilenameLen {
		return req, &ValidationError{http.StatusBadRequest, "invalid_request", "filename exceeds 120 characters"}
	}
	if strings.TrimSpace(req.Content) == "" {
		return req, &ValidationError{http.StatusBadRequest, "invalid_request", "content must not be empty"}
	}
	if len(req.Content) > maxContentBytes {
		return req, &ValidationError{http.StatusRequestEntityTooLarge, "payload_too_large", "content exceeds 200 KB"}
	}
	if strings.Count(req.Content, "\n")+1 > maxContentLines {
		return req, &ValidationError{http.StatusRequestEntityTooLarge, "payload_too_large", "content exceeds 4000 lines"}
	}
	if req.Kind == "" {
		req.Kind = "auto"
	}
	if !validKinds[req.Kind] {
		return req, &ValidationError{http.StatusBadRequest, "invalid_request", "unknown kind"}
	}
	return req, nil
}

// MaxBodyBytes is the largest request body the API layer should accept.
const MaxBodyBytes = maxContentBytes + 4<<10

// Analyze runs rules + AI on an already validated request.
func Analyze(ctx context.Context, req AnalyzeRequest) AnalyzeResponse { return analyze(ctx, req) }

func severityRank(verdict string) int {
	switch verdict {
	case "BLOCK":
		return 3
	case "REVIEW":
		return 2
	default:
		return 1
	}
}

func analyze(ctx context.Context, req AnalyzeRequest) AnalyzeResponse {
	start := time.Now()
	kind := req.Kind
	if kind == "auto" {
		kind = inferKind(req.Filename, req.Content)
	}

	findings := runRules(kind, req.Content)
	rulesVerdict := "NO_ISSUES_FOUND"
	for _, f := range findings {
		if f.Severity == "block" {
			rulesVerdict = "BLOCK"
			break
		}
		rulesVerdict = "REVIEW"
	}

	if rulesVerdict == "BLOCK" {

		return AnalyzeResponse{
			Verdict:    "BLOCK",
			Confidence: 0,
			Degraded:   false,
			AIUsed:     false,
			DurationMS: time.Since(start).Milliseconds(),
			Summary:    "Blocking security findings detected by the rules engine.",
			Findings:   findings,
			Limitations: "AI was not consulted: a blocking rule already " +
				"decides the verdict, and AI can never lower it.",
		}
	}

	degraded := func(limitations string) AnalyzeResponse {
		return AnalyzeResponse{
			Verdict:     "REVIEW",
			Confidence:  0,
			Degraded:    true,
			AIUsed:      false,
			DurationMS:  time.Since(start).Milliseconds(),
			Summary:     "The AI layer could not complete, so this submission cannot be cleared.",
			Findings:    findings,
			Limitations: limitations,
		}
	}

	if !aiGate.tryAcquire() {
		return degraded("AI capacity is saturated; verdict capped at REVIEW.")
	}
	defer aiGate.release()

	ctx, cancel := context.WithTimeout(ctx, 9500*time.Millisecond)
	defer cancel()
	ai, providerName, ok := analyzeWithAI(ctx, kind, req.Content)
	if !ok {
		return degraded("AI layer unavailable (all providers failed or are unconfigured); verdict capped at REVIEW.")
	}

	final := ai.Verdict
	if severityRank(rulesVerdict) > severityRank(ai.Verdict) {
		final = rulesVerdict
	}
	summary := ai.Summary
	if final == rulesVerdict && rulesVerdict != ai.Verdict {
		summary = "Rules findings require review. AI summary: " + ai.Summary
	}
	limitations := "AI verdict by " + providerName + "."
	if final == "NO_ISSUES_FOUND" && len(req.Content) > aiMaxContentBytes {

		final = "REVIEW"
		summary = "The submission exceeds the AI review window; only part of it was AI-reviewed, so it cannot be cleared."
		limitations = "AI reviewed only the first 32 KB of the submission; verdict capped at REVIEW."
	}
	return AnalyzeResponse{
		Verdict:     final,
		Confidence:  ai.Confidence,
		Degraded:    false,
		AIUsed:      true,
		DurationMS:  time.Since(start).Milliseconds(),
		Summary:     summary,
		Findings:    findings,
		Limitations: limitations,
	}
}

func inferKind(filename, content string) string {
	name := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(name, ".env") || name == ".env":
		return "env"
	case strings.Contains(name, "dockerfile"):
		return "dockerfile"
	case strings.HasSuffix(name, ".go"):
		return "go"
	case strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".ts"):
		return "js"
	case strings.HasSuffix(name, ".diff") || strings.HasSuffix(name, ".patch"):
		return "diff"
	}
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "FROM ") {
			return "dockerfile"
		}
		if strings.HasPrefix(trimmed, "@@") {
			return "diff"
		}
	}
	return "config"
}

// InferKind resolves kind "auto" to a concrete kind (used by the platform to
// decide whether the auto-patcher can help with a submission).
func InferKind(filename, content string) string { return inferKind(filename, content) }
