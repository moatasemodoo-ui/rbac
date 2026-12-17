package phishing

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Match HTTP and HTTPS links.
var linkPattern = regexp.MustCompile(`https?://[^\s]+`)

// Check links for suspicious patterns.
func checkLinks(email string) (int, []string) {
	points := 0
	reasons := []string{}

	for _, raw := range linkPattern.FindAllString(email, -1) {
		link := strings.Trim(raw, ".,:;!?\"'()<>")
		u, err := url.Parse(link)
		if err != nil || u.Host == "" {
			continue
		}
		if u.Scheme == "http" {
			points += 15
			reasons = append(reasons, "Link uses plain HTTP: "+u.Host)
		}
		if strings.Contains(link, "@") {
			points += 25
			reasons = append(reasons, "Link hides its real destination behind @: "+u.Host)
		}
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			points += 20
			reasons = append(reasons, "Link uses a raw IP address: "+u.Host)
		}
		if len(link) > 75 {
			points += 5
			reasons = append(reasons, "Link is unusually long: "+u.Host)
		}
	}

	// Limit the total link score to 40.
	if points > 40 {
		points = 40
	}
	return points, reasons
}
