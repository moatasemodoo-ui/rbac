package quota

import (
	"sync"
	"testing"
	"time"
)

func TestQuotaAllowsUpToMax(t *testing.T) {
	q := New(3, time.Minute)
	for i := 0; i < 3; i++ {
		if !q.Allow() {
			t.Fatalf("call %d should be allowed", i+1)
		}
	}
	if q.Allow() {
		t.Fatalf("4th call should be denied")
	}
}

func TestQuotaResetsAfterWindow(t *testing.T) {
	q := New(1, 50*time.Millisecond)
	if !q.Allow() {
		t.Fatalf("first call should be allowed")
	}
	if q.Allow() {
		t.Fatalf("second call should be denied")
	}
	time.Sleep(60 * time.Millisecond)
	if !q.Allow() {
		t.Fatalf("call after window should be allowed")
	}
}

func TestQuotaConcurrent(t *testing.T) {
	q := New(100, time.Minute)
	var wg sync.WaitGroup
	allowed := make(chan bool, 200)
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			allowed <- q.Allow()
		}()
	}
	wg.Wait()
	close(allowed)
	count := 0
	for ok := range allowed {
		if ok {
			count++
		}
	}
	if count != 100 {
		t.Fatalf("expected exactly 100 allowed, got %d", count)
	}
}
