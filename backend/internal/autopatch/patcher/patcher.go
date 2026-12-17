package patcher

import (
	"fmt"
	"sort"
	"strings"
)

// Hunk is one independent fix: replace lines StartLine..EndLine (1-based,
// inclusive, counted in the ORIGINAL file) with Replacement.
type Hunk struct {
	ID          string `json:"id"`
	StartLine   int    `json:"startLine"`
	EndLine     int    `json:"endLine"`
	Replacement string `json:"replacement"`
}

// ApplyHunks returns the original source with all hunks applied.
func ApplyHunks(original string, hunks []Hunk) (string, error) {
	lines := strings.Split(original, "\n")

	sorted := make([]Hunk, len(hunks))
	copy(sorted, hunks)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].StartLine < sorted[j].StartLine })

	for i, h := range sorted {
		if h.StartLine < 1 || h.EndLine < h.StartLine || h.EndLine > len(lines) {
			return "", fmt.Errorf("hunk %q out of range: lines %d-%d of %d",
				h.ID, h.StartLine, h.EndLine, len(lines))
		}
		if i > 0 && h.StartLine <= sorted[i-1].EndLine {
			return "", fmt.Errorf("hunks %q and %q overlap (lines %d-%d)",
				sorted[i-1].ID, h.ID, h.StartLine, h.EndLine)
		}
	}

	for i := len(sorted) - 1; i >= 0; i-- {
		h := sorted[i]
		replacement := strings.Split(h.Replacement, "\n")
		next := make([]string, 0, len(lines)-(h.EndLine-h.StartLine)+len(replacement))
		next = append(next, lines[:h.StartLine-1]...)
		next = append(next, replacement...)
		next = append(next, lines[h.EndLine:]...)
		lines = next
	}
	return strings.Join(lines, "\n"), nil
}
