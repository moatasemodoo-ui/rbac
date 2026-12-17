package phishing

import (
	"fmt"
	"strings"
)

// One rule check with a fixed score.
type Check struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Points int    `json:"points"`
	Max    int    `json:"max"`
	Hit    bool   `json:"hit"`
	Detail string `json:"detail"`
}

// Final analysis result.
type Result struct {
	Verdict    string   `json:"verdict"`
	Score      int      `json:"score"`
	Confidence int      `json:"confidence"`
	AIUsed     bool     `json:"aiUsed"`
	Checks     []Check  `json:"checks"`
	Reasons    []string `json:"reasons"`
}

// Words used to detect urgency and pressure.
var suspiciousWords = map[string]bool{
	"urgent":       true,
	"verify":       true,
	"password":     true,
	"suspended":    true,
	"click":        true,
	"confirm":      true,
	"immediately":  true,
	"expires":      true,
	"unauthorized": true,
	"locked":       true,
}

// Convert the score into a verdict.
func verdictFor(score int) string {
	switch {
	case score >= 50:
		return "phishing"
	case score >= 20:
		return "suspicious"
	default:
		return "safe"
	}
}

// Check for suspicious links.
func checkLink(email string) Check {
	c := Check{ID: "link", Label: "Suspicious link", Max: 30}
	points, reasons := checkLinks(email)
	if points > 0 {
		c.Hit = true
		c.Points = 30
		c.Detail = strings.Join(reasons, "; ")
	}
	return c
}

// Detect two or more different urgency words.
func checkUrgency(email string) Check {
	c := Check{ID: "urgency", Label: "Urgency and pressure", Max: 25}
	seen := map[string]bool{}
	for _, word := range strings.Fields(strings.ToLower(email)) {
		word = strings.Trim(word, ".,:;!?\"'")
		if suspiciousWords[word] {
			seen[word] = true
		}
	}
	if len(seen) >= 2 {
		c.Hit = true
		c.Points = 25
		c.Detail = fmt.Sprintf("Pressure language detected: %d suspicious words", len(seen))
	}
	return c
}

// Run all five rules and calculate the total score.
func Analyze(email string) Result {
	checks := []Check{
		checkLink(email),
		checkUrgency(email),
		checkCredentialRequest(email),
		checkGenericGreeting(email),
		checkClosureThreat(email),
	}
	score := 0
	reasons := []string{}
	for _, c := range checks {
		if c.Hit {
			score += c.Points
			reasons = append(reasons, c.Detail)
		}
	}
	return Result{
		Verdict: verdictFor(score),
		Score:   score,
		Checks:  checks,
		Reasons: reasons,
	}
}
