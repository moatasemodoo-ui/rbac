package quota

import (
	"sync"
	"time"
)

// Quota عدّاد حصّة مشترك: يسمح بعدد محدد من المكالمات في كل نافذة زمنية،
// ويمنع ما زاد عنها. القفل يجعله آمنًا مع الطلبات المتزامنة.
type Quota struct {
	mu          sync.Mutex
	max         int
	window      time.Duration
	used        int
	windowStart time.Time
}

// New ينشئ حصّة جديدة: max مكالمة في كل window.
func New(max int, window time.Duration) *Quota {
	return &Quota{max: max, window: window, windowStart: time.Now()}
}

// Allow يرجع true إذا كان مسموحًا بهذه المكالمة، ويحسبها.
// ويرجع false إذا استُنفدت الحصّة في النافذة الحالية.
func (q *Quota) Allow() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	if now.Sub(q.windowStart) >= q.window {
		q.windowStart = now
		q.used = 0
	}
	if q.used >= q.max {
		return false
	}
	q.used++
	return true
}
