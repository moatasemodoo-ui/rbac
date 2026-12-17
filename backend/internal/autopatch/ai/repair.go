package ai

import (
	"context"
	"fmt"
	"strings"
	"time"

	"secplatform/internal/autopatch/detector"
	"secplatform/internal/autopatch/patcher"
	"secplatform/internal/autopatch/verifier"
)

// Repair يطلب إصلاحًا من المزود، ويطبقه، ويتحقق منه.
// إذا رفض المدقق الإصلاح، يعيد المحاولة مرة واحدة مع رسالة الخطأ كتغذية راجعة.
// ويرجع الكود المُصلَح والهَنكات، أو خطأ إذا فشلت المحاولتان.
func Repair(ctx context.Context, p Provider, code string, findings []detector.Finding) (string, []patcher.Hunk, error) {
	if len(findings) == 0 {
		return "", nil, fmt.Errorf("repair: no findings to fix")
	}
	feedback := ""
	for attempt := 1; attempt <= 2; attempt++ {
		// نقسم الوقت المتبقي على المحاولات الباقية، فلا تستهلك
		// المحاولة الأولى الميزانية كلها وتترك الثانية بلا وقت.
		attemptCtx := ctx
		cancel := func() {}
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return "", nil, fmt.Errorf("repair: time budget exhausted: %s", feedback)
			}
			attemptCtx, cancel = context.WithTimeout(ctx, remaining/time.Duration(3-attempt))
		}
		hunks, err := p.GeneratePatch(attemptCtx, Request{Code: code, Findings: findings, Feedback: feedback})
		cancel()
		if err != nil {
			if strings.Contains(err.Error(), "rate limit") || ctx.Err() != nil {
				return "", nil, err
			}
			feedback = err.Error()
			continue
		}
		patched, err := patcher.ApplyHunks(code, hunks)
		if err != nil {
			feedback = err.Error()
			continue
		}
		if err := verifier.Verify(code, patched, ""); err != nil {
			feedback = err.Error()
			continue
		}
		return patched, hunks, nil
	}
	return "", nil, fmt.Errorf("repair: failed after 2 attempts: %s", feedback)
}
