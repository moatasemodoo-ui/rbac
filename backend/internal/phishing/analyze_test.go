package phishing

import (
	"strings"
	"testing"
)

// Test suspicious links and detect the real host.
func TestLinkSignalAlone(t *testing.T) {
	r := Analyze("Please visit http://bank-secure.example@evil-site.com/login to continue.")
	if r.Score != 30 || r.Verdict != "suspicious" {
		t.Fatalf("link alone: got %+v, want 30/suspicious", r)
	}
	if !r.Checks[0].Hit || !strings.Contains(r.Checks[0].Detail, "evil-site.com") {
		t.Fatalf("link check must hit and expose the real host, got %+v", r.Checks[0])
	}
}

// Repeating one urgency word should not increase the score.
func TestUrgencyNeedsTwoDistinctWords(t *testing.T) {
	r := Analyze("urgent urgent urgent")
	if r.Score != 0 {
		t.Fatalf("one repeated word: got score %d, want 0", r.Score)
	}
	r = Analyze("URGENT: verify your account immediately")
	if r.Score != 25 || r.Verdict != "suspicious" {
		t.Fatalf("urgency: got %+v, want 25/suspicious", r)
	}
}

// Four detected rules should produce a score of 90.
func TestFullHouse(t *testing.T) {
	r := Analyze("URGENT: Dear customer, your account is suspended. Please enter your password and credit card details immediately. http://bank-secure.example@evil-site.com/login")
	// Link 30 + urgency 25 + credentials 25 + greeting 10 = 90.
	if r.Score != 90 || r.Verdict != "phishing" {
		t.Fatalf("full house: got %+v, want 90/phishing", r)
	}
}

// Test the suspicious verdict boundary at score 20.
func TestSuspiciousBoundary(t *testing.T) {
	r := Analyze("Dear customer, your account will be closed.")
	// Greeting 10 + closure threat 10 = 20.
	if r.Score != 20 || r.Verdict != "suspicious" {
		t.Fatalf("boundary: got %+v, want 20/suspicious", r)
	}
}

// A credential request should produce 25 points.
func TestCredentialRequest(t *testing.T) {
	r := Analyze("Enter your password and your credit card number to update your payment.")
	if r.Score != 25 {
		t.Fatalf("credentials: got score %d, want 25", r.Score)
	}
}

// A clean email should have no detected rules.
func TestCleanEmail(t *testing.T) {
	r := Analyze("Hi team, the meeting is moved to 3 PM tomorrow. Regards, Sara")
	if r.Score != 0 || r.Verdict != "safe" || len(r.Checks) != 5 {
		t.Fatalf("clean: got %+v, want 0/safe/5 checks", r)
	}
	for _, c := range r.Checks {
		if c.Hit {
			t.Fatalf("clean: check %s must not hit", c.ID)
		}
	}
}

// Test a business email that the rules may not detect.
func TestCFORulesBlind(t *testing.T) {
	r := Analyze("Hi, this is the CFO office. Please process the attached invoice payment to the new vendor account before end of day and keep it confidential.")
	if r.Score != 0 || r.Verdict != "safe" {
		t.Fatalf("CFO: got %+v, want 0/safe from rules alone", r)
	}
}

// Test that AI scores stay within their declared verdict range.
func TestClampToVerdict(t *testing.T) {
	cases := []struct {
		verdict string
		score   int
		want    int
	}{
		{"safe", 92, 19},       // Safe verdict with a high score.
		{"safe", 5, 5},         // Consistent score stays unchanged.
		{"suspicious", 90, 49}, // Limit the score to 49.
		{"suspicious", 3, 20},  // Raise the score to 20.
		{"phishing", 85, 85},
		{"phishing", 10, 50},   // Phishing must not have a safe score.
		{"phishing", 140, 100}, // Limit the score to 100.
		{"", 42, 42},           // Keep the score when no verdict is given.
	}
	for _, c := range cases {
		if got := clampToVerdict(c.verdict, c.score); got != c.want {
			t.Errorf("clampToVerdict(%q, %d) = %d, want %d", c.verdict, c.score, got, c.want)
		}
	}
}
