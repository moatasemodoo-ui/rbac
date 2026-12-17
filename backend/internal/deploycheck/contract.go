package deploycheck

const (
	VerdictBlock         = "BLOCK"
	VerdictReview        = "REVIEW"
	VerdictNoIssuesFound = "NO_ISSUES_FOUND"

	SeverityBlock  = "block"
	SeverityReview = "review"
)

type AnalyzeRequest struct {
	Kind     string `json:"kind"`
	Filename string `json:"filename,omitempty"`
	Content  string `json:"content"`
}

type Finding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Line        int    `json:"line"`
	Title       string `json:"title"`
	Explanation string `json:"explanation"`
	Fix         string `json:"fix"`
}

type AnalyzeResponse struct {
	Verdict     string    `json:"verdict"`
	Confidence  int       `json:"confidence"`
	Degraded    bool      `json:"degraded"`
	AIUsed      bool      `json:"ai_used"`
	DurationMS  int64     `json:"duration_ms"`
	Summary     string    `json:"summary"`
	Findings    []Finding `json:"findings"`
	Limitations string    `json:"limitations"`
}

type ErrorResponse struct {
	Error ErrorBody `json:"error"`
}

type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
