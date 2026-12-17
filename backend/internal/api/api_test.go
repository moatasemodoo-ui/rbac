package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"secplatform/internal/auth"
	"secplatform/internal/autopatch/ai"
	"secplatform/internal/rbac"
)

const vulnGo = "package main\n\nimport \"database/sql\"\n\nfunc get(db *sql.DB, id string) {\n\tdb.QueryRow(\"SELECT name FROM users WHERE id = '\" + id + \"'\")\n}\n"

func newTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	users := auth.NewStore([]byte("test-secret"), time.Hour)
	for name, role := range map[string]rbac.Role{
		"admin": rbac.Admin, "sara": rbac.SecurityEngineer, "omar": rbac.Developer, "lina": rbac.Employee,
	} {
		if err := users.Add(name, "pw-"+name, role); err != nil {
			t.Fatal(err)
		}
	}
	s := New(users, ai.StubProvider{})
	return s, s.Handler()
}

func do(h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func login(t *testing.T, h http.Handler, user string) string {
	t.Helper()
	rec := do(h, "POST", "/api/auth/login", "", map[string]string{"username": user, "password": "pw-" + user})
	if rec.Code != 200 {
		t.Fatalf("login %s: %d %s", user, rec.Code, rec.Body)
	}
	var out struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Token
}

// The core RBAC guarantee: every (role, route) pair gives exactly the
// expected answer. 403 means "signed in but not allowed", never 200.
func TestPermissionMatrix(t *testing.T) {
	_, h := newTestServer(t)
	routes := []struct {
		name, method, path string
		perm               rbac.Permission
		body               any
	}{
		{"phishing", "POST", "/api/phishing/check", rbac.PhishingCheck, map[string]string{"email": "Dear customer, verify your password urgently"}},
		{"deploy", "POST", "/api/deploy/analyze", rbac.DeployAnalyze, map[string]string{"kind": "env", "content": "AWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLEKEY12345"}},
		{"patch-generate", "POST", "/api/patch/generate", rbac.PatchGenerate, map[string]string{"code": vulnGo}},
		{"patch-verify", "POST", "/api/patch/verify", rbac.PatchVerify, map[string]any{"code": vulnGo, "hunks": []any{}}},
		{"audit", "GET", "/api/audit", rbac.AuditRead, nil},
		{"users", "GET", "/api/admin/users", rbac.UsersManage, nil},
	}
	// Expected access is written out by hand, NOT derived from the rbac
	// package, so a mistake in the role table cannot make this test pass.
	allowed := map[string]map[string]bool{
		"admin": {"phishing": true, "deploy": true, "patch-generate": true, "patch-verify": true, "audit": true, "users": true},
		"sara":  {"phishing": true, "deploy": true, "patch-generate": true, "patch-verify": true, "audit": true},
		"omar":  {"deploy": true, "patch-generate": true, "patch-verify": true},
		"lina":  {"phishing": true},
	}
	for _, user := range []string{"admin", "sara", "omar", "lina"} {
		tok := login(t, h, user)
		for _, rt := range routes {
			rec := do(h, rt.method, rt.path, tok, rt.body)
			if allowed[user][rt.name] {
				if rec.Code != 200 {
					t.Errorf("%s -> %s: want 200, got %d %s", user, rt.name, rec.Code, rec.Body)
				}
			} else if rec.Code != 403 {
				t.Errorf("%s -> %s: want 403, got %d", user, rt.name, rec.Code)
			}
		}
	}
}

func TestUnauthenticatedAndTamperedTokens(t *testing.T) {
	_, h := newTestServer(t)
	for _, tok := range []string{"", "garbage", "a.b"} {
		if rec := do(h, "POST", "/api/phishing/check", tok, map[string]string{"email": "x"}); rec.Code != 401 {
			t.Errorf("token %q: want 401, got %d", tok, rec.Code)
		}
	}
	// Forge: take lina's token and swap the payload for another user.
	good := login(t, h, "lina")
	forged := "eyJzdWIiOiJhZG1pbiIsImV4cCI6OTk5OTk5OTk5OX0." + strings.SplitN(good, ".", 2)[1]
	if rec := do(h, "GET", "/api/admin/users", forged, nil); rec.Code != 401 {
		t.Errorf("forged token: want 401, got %d", rec.Code)
	}
}

func TestBadLoginAndLockout(t *testing.T) {
	_, h := newTestServer(t)
	var last int
	for i := 0; i < 6; i++ {
		last = do(h, "POST", "/api/auth/login", "", map[string]string{"username": "lina", "password": "wrong"}).Code
	}
	if last != 429 {
		t.Errorf("after repeated failures want 429, got %d", last)
	}
	if rec := do(h, "POST", "/api/auth/login", "", map[string]string{"username": "ghost", "password": "x"}); rec.Code != 401 {
		t.Errorf("unknown user: want 401, got %d", rec.Code)
	}
}

// A role change must apply to tokens that were already issued.
func TestRoleChangeAppliesImmediately(t *testing.T) {
	_, h := newTestServer(t)
	admin, lina := login(t, h, "admin"), login(t, h, "lina")
	body := map[string]string{"kind": "env", "content": "DEBUG=true"}
	if rec := do(h, "POST", "/api/deploy/analyze", lina, body); rec.Code != 403 {
		t.Fatalf("employee should be denied deploy, got %d", rec.Code)
	}
	if rec := do(h, "PUT", "/api/admin/users/lina/role", admin, map[string]string{"role": "developer"}); rec.Code != 200 {
		t.Fatalf("promote: %d %s", rec.Code, rec.Body)
	}
	if rec := do(h, "POST", "/api/deploy/analyze", lina, body); rec.Code != 200 {
		t.Errorf("after promotion same token should be allowed, got %d", rec.Code)
	}
	if rec := do(h, "PUT", "/api/admin/users/lina/role", lina, map[string]string{"role": "admin"}); rec.Code != 403 {
		t.Errorf("self-promotion must be forbidden, got %d", rec.Code)
	}
}

func TestCannotDemoteLastAdmin(t *testing.T) {
	_, h := newTestServer(t)
	admin := login(t, h, "admin")
	if rec := do(h, "PUT", "/api/admin/users/admin/role", admin, map[string]string{"role": "employee"}); rec.Code != 400 {
		t.Errorf("want 400, got %d", rec.Code)
	}
	if rec := do(h, "PUT", "/api/admin/users/admin/role", admin, map[string]string{"role": "superuser"}); rec.Code != 400 {
		t.Errorf("unknown role: want 400, got %d", rec.Code)
	}
}

func TestAuditRecordsDenialsWithoutContent(t *testing.T) {
	s, h := newTestServer(t)
	lina := login(t, h, "lina")
	secret := "TOP-SECRET-MARKER-123"
	do(h, "POST", "/api/deploy/analyze", lina, map[string]string{"kind": "env", "content": "X=" + secret})
	do(h, "POST", "/api/phishing/check", "", map[string]string{"email": "x"})
	var denied, anon bool
	for _, e := range s.Audit.Recent(50) {
		if e.Username == "lina" && e.Outcome == "denied" && e.Permission == "deploy:analyze" && e.Status == 403 {
			denied = true
		}
		if e.Outcome == "unauthenticated" && e.Status == 401 {
			anon = true
		}
		if b, _ := json.Marshal(e); strings.Contains(string(b), secret) {
			t.Error("audit log must never contain submitted content")
		}
	}
	if !denied || !anon {
		t.Errorf("audit missing events: denied=%v anon=%v", denied, anon)
	}
}

// The hand-off between tools: the deploy checker flags Go code the
// auto-patcher can fix, and the patcher then produces a verified patch.
func TestDeployToPatchHandoff(t *testing.T) {
	_, h := newTestServer(t)
	sara := login(t, h, "sara")
	rec := do(h, "POST", "/api/deploy/analyze", sara, map[string]string{"kind": "auto", "filename": "db.go", "content": vulnGo})
	var d struct {
		Kind      string `json:"kind"`
		Patchable bool   `json:"patchable"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &d)
	if d.Kind != "go" || !d.Patchable {
		t.Fatalf("want kind=go patchable=true, got %+v (%s)", d, rec.Body)
	}
	rec = do(h, "POST", "/api/patch/generate", sara, map[string]string{"code": vulnGo})
	var p struct {
		Hunks   []any  `json:"hunks"`
		Patched string `json:"patched"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if rec.Code != 200 || len(p.Hunks) != 1 || !strings.Contains(p.Patched, "id = ?") {
		t.Fatalf("patch failed: %d %s", rec.Code, rec.Body)
	}
}

func TestPerUserAIQuota(t *testing.T) {
	_, h := newTestServer(t)
	omar := login(t, h, "omar")
	var codes []int
	for i := 0; i < 12; i++ {
		codes = append(codes, do(h, "POST", "/api/patch/generate", omar, map[string]string{"code": vulnGo}).Code)
	}
	if codes[9] != 200 || codes[10] != 429 {
		t.Errorf("want 10 allowed then 429, got %v", codes)
	}
	// Another user is unaffected by omar's usage.
	sara := login(t, h, "sara")
	if rec := do(h, "POST", "/api/patch/generate", sara, map[string]string{"code": vulnGo}); rec.Code != 200 {
		t.Errorf("sara should still have quota, got %d", rec.Code)
	}
}

func TestUnifiedErrorShapeAndStrictInput(t *testing.T) {
	_, h := newTestServer(t)
	omar := login(t, h, "omar")
	rec := do(h, "POST", "/api/deploy/analyze", omar, map[string]any{"kind": "env", "content": "x", "extra": 1})
	var e struct {
		Error struct{ Code, Message string }
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	if rec.Code != 400 || e.Error.Code != "invalid_request" {
		t.Errorf("unknown field: %d %s", rec.Code, rec.Body)
	}
	rec = do(h, "POST", "/api/patch/generate", omar, map[string]string{"code": "not go at all {{{"})
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	if rec.Code != 400 || e.Error.Code != "invalid_code" {
		t.Errorf("bad Go: %d %s", rec.Code, rec.Body)
	}
}
