package ai

import (
	"context"

	"secplatform/internal/autopatch/detector"
	"secplatform/internal/autopatch/patcher"
)

// Request هو طلب إصلاح واحد: الكود، والثغرات، ورسالة الخطأ من المحاولة السابقة.
type Request struct {
	Code     string
	Findings []detector.Finding
	Feedback string
}

// Provider هو عقد أي مزود ذكاء: خذ الطلب، وأعد قائمة هَنكات.
type Provider interface {
	GeneratePatch(ctx context.Context, req Request) ([]patcher.Hunk, error)
}

// StubProvider مزود وهمي للاختبار فقط: لا يتصل بأي شبكة،
// ويعيد الإصلاح المعروف لحقن SQL عند سطر الثغرة.
type StubProvider struct{}

func (StubProvider) GeneratePatch(ctx context.Context, req Request) ([]patcher.Hunk, error) {
	for _, f := range req.Findings {
		if f.ID == "SQLInjection" {
			return []patcher.Hunk{{
				ID:          "SQLInjection-1",
				StartLine:   f.Line,
				EndLine:     f.Line,
				Replacement: "\tdb.QueryRow(\"SELECT name FROM users WHERE id = ?\", id)",
			}}, nil
		}
	}
	return nil, nil
}
