package phishing

import "strings"

// Phrases used to detect sensitive data requests.
var credentialPhrases = []string{
	"enter your password",
	"confirm your password",
	"credit card",
	"card number",
	"update your payment",
}

// Common greetings without a personal name.
var genericGreetings = []string{
	"dear customer",
	"dear user",
	"dear member",
	"dear client",
}

// Phrases used to detect account closure threats.
var closureThreats = []string{
	"will be closed",
	"will be terminated",
	"will be deactivated",
	"will be permanently closed",
	"account closure",
}

// Create a rule that checks for matching phrases.
func phraseCheck(id, label string, max int, phrases []string, detail, email string) Check {
	c := Check{ID: id, Label: label, Max: max}
	text := strings.ToLower(email)
	for _, phrase := range phrases {
		if strings.Contains(text, phrase) {
			c.Hit = true
			c.Points = max
			c.Detail = detail
			break
		}
	}
	return c
}

// Check for requests for passwords or payment data.
func checkCredentialRequest(email string) Check {
	return phraseCheck("credentials", "Requests sensitive data", 25,
		credentialPhrases, "Asks for sensitive credentials or payment data", email)
}

// Check for generic greetings.
func checkGenericGreeting(email string) Check {
	return phraseCheck("greeting", "Generic greeting", 10,
		genericGreetings, "Generic greeting without a personal name", email)
}

// Check for account closure threats.
func checkClosureThreat(email string) Check {
	return phraseCheck("closure", "Account closure threat", 10,
		closureThreats, "Threatens to close the account", email)
}
