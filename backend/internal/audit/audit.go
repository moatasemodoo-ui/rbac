// Package audit keeps a bounded, in-memory record of who did what.
// It stores metadata only (user, permission, outcome, verdict) and never the
// submitted emails, code or configs: not keeping that data is a design rule
// inherited from the three original tools.
package audit

import (
	"sync"
	"time"
)

type Event struct {
	Time       time.Time `json:"time"`
	Username   string    `json:"username"`
	Role       string    `json:"role"`
	Permission string    `json:"permission"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	Outcome    string    `json:"outcome"` // allowed | denied | unauthenticated
	Detail     string    `json:"detail,omitempty"`
}

type Log struct {
	mu     sync.Mutex
	events []Event
	max    int
}

func New(max int) *Log { return &Log{max: max} }

func (l *Log) Add(e Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
	if len(l.events) > l.max {
		l.events = l.events[len(l.events)-l.max:]
	}
}

// Recent returns up to n events, newest first.
func (l *Log) Recent(n int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > len(l.events) {
		n = len(l.events)
	}
	out := make([]Event, 0, n)
	for i := len(l.events) - 1; i >= len(l.events)-n; i-- {
		out = append(out, l.events[i])
	}
	return out
}
