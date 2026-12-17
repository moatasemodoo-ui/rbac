// Package api wires the three tools behind one server and applies RBAC.
//
// Every protected route is registered through require(permission, handler):
//
//	request -> authenticate (401) -> role holds permission? (403) -> handler
//
// and every outcome, including refusals, is written to the audit log.
package api

import (
	"context"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"secplatform/internal/audit"
	"secplatform/internal/auth"
	"secplatform/internal/autopatch/ai"
	"secplatform/internal/autopatch/quota"
	"secplatform/internal/httpx"
	"secplatform/internal/rbac"
)

type ctxKey int

const (
	userKey ctxKey = iota
	detailKey
)

// Server holds the shared pieces all three tools use.
type Server struct {
	Users    *auth.Store
	Audit    *audit.Log
	Provider ai.Provider // auto-patcher's AI provider

	patchQuota *quota.Quota // platform-wide AI budget for the patcher
	userMu     sync.Mutex
	userQuota  map[string]*quota.Quota // per-user AI budget
	origins    map[string]bool
}

func New(users *auth.Store, p ai.Provider) *Server {
	origins := map[string]bool{"http://localhost:5173": true, "http://127.0.0.1:5173": true}
	if extra := os.Getenv("PLATFORM_ALLOWED_ORIGINS"); extra != "" {
		for _, o := range strings.Split(extra, ",") {
			origins[strings.TrimSpace(o)] = true
		}
	}
	return &Server{
		Users: users, Audit: audit.New(1000), Provider: p,
		patchQuota: quota.New(30, time.Minute),
		userQuota:  map[string]*quota.Quota{},
		origins:    origins,
	}
}

// allowAI charges one AI call to the user's own budget (10/min) and then to
// the platform-wide budget (30/min), so one user cannot drain everyone's.
func (s *Server) allowAI(username string) bool {
	s.userMu.Lock()
	q := s.userQuota[username]
	if q == nil {
		q = quota.New(10, time.Minute)
		s.userQuota[username] = q
	}
	s.userMu.Unlock()
	return q.Allow() && s.patchQuota.Allow()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /api/auth/login", s.login)

	// any signed-in user (no specific permission)
	mux.Handle("GET /api/auth/me", s.authenticated(s.me))

	// one permission per tool action
	mux.Handle("POST /api/phishing/check", s.require(rbac.PhishingCheck, s.phishingCheck))
	mux.Handle("POST /api/deploy/analyze", s.require(rbac.DeployAnalyze, s.deployAnalyze))
	mux.Handle("POST /api/patch/generate", s.require(rbac.PatchGenerate, s.patchGenerate))
	mux.Handle("POST /api/patch/verify", s.require(rbac.PatchVerify, s.patchVerify))

	// platform administration
	mux.Handle("GET /api/audit", s.require(rbac.AuditRead, s.auditList))
	mux.Handle("GET /api/admin/users", s.require(rbac.UsersManage, s.usersList))
	mux.Handle("PUT /api/admin/users/{username}/role", s.require(rbac.UsersManage, s.userSetRole))

	return s.secureHeaders(s.cors(mux))
}

// ---- middleware ----

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }

func currentUser(r *http.Request) auth.UserInfo {
	u, _ := r.Context().Value(userKey).(auth.UserInfo)
	return u
}

// setDetail lets a handler attach a short, non-sensitive note (e.g. the
// verdict) to the audit event of the current request.
func setDetail(r *http.Request, detail string) {
	if p, ok := r.Context().Value(detailKey).(*string); ok {
		*p = detail
	}
}

func (s *Server) authenticated(h http.HandlerFunc) http.Handler {
	return s.guard("", h)
}

func (s *Server) require(p rbac.Permission, h http.HandlerFunc) http.Handler {
	return s.guard(p, h)
}

func (s *Server) guard(need rbac.Permission, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ev := audit.Event{Time: time.Now().UTC(), Method: r.Method, Path: r.URL.Path, Permission: string(need)}

		user, err := s.Users.Authenticate(bearer(r))
		if err != nil {
			ev.Username, ev.Outcome, ev.Status = "-", "unauthenticated", http.StatusUnauthorized
			s.Audit.Add(ev)
			w.Header().Set("WWW-Authenticate", `Bearer`)
			httpx.Error(w, http.StatusUnauthorized, "unauthenticated", "sign in to continue")
			return
		}
		ev.Username, ev.Role = user.Username, string(user.Role)

		if need != "" && !user.Role.Can(need) {
			ev.Outcome, ev.Status = "denied", http.StatusForbidden
			s.Audit.Add(ev)
			httpx.Error(w, http.StatusForbidden, "forbidden", "your role does not have the "+string(need)+" permission")
			return
		}

		var detail string
		ctx := context.WithValue(r.Context(), userKey, user)
		ctx = context.WithValue(ctx, detailKey, &detail)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		h(rec, r.WithContext(ctx))

		ev.Outcome, ev.Status, ev.Detail = "allowed", rec.status, detail
		s.Audit.Add(ev)
	})
}

func (s *Server) secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); s.origins[o] {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Vary", "Origin")
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
