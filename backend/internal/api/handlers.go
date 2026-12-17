package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"secplatform/internal/auth"
	"secplatform/internal/autopatch/ai"
	"secplatform/internal/autopatch/detector"
	"secplatform/internal/autopatch/patcher"
	"secplatform/internal/autopatch/verifier"
	"secplatform/internal/deploycheck"
	"secplatform/internal/httpx"
	"secplatform/internal/phishing"
	"secplatform/internal/rbac"
)

// ---- auth ----

type userView struct {
	auth.UserInfo
	Permissions []rbac.Permission `json:"permissions"`
}

func view(u auth.UserInfo) userView {
	return userView{UserInfo: u, Permissions: u.Role.Permissions()}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !httpx.Decode(w, r, 4<<10, &req) {
		return
	}
	token, u, err := s.Users.Login(req.Username, req.Password)
	switch {
	case errors.Is(err, auth.ErrLocked):
		w.Header().Set("Retry-After", "60")
		httpx.Error(w, http.StatusTooManyRequests, "rate_limited", err.Error())
	case err != nil:
		httpx.Error(w, http.StatusUnauthorized, "bad_credentials", err.Error())
	default:
		httpx.JSON(w, http.StatusOK, map[string]any{"token": token, "user": view(u)})
	}
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	httpx.JSON(w, http.StatusOK, view(currentUser(r)))
}

// ---- tool 1: phishing checker ----

const maxEmailBytes = 256 << 10

func (s *Server) phishingCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if !httpx.Decode(w, r, maxEmailBytes+1024, &req) {
		return
	}
	if len(req.Email) == 0 || len(req.Email) > maxEmailBytes {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "email must be 1 byte to 256 KB")
		return
	}
	res := phishing.AnalyzeWithAI(r.Context(), req.Email)
	setDetail(r, "verdict="+res.Verdict)
	httpx.JSON(w, http.StatusOK, res)
}

// ---- tool 2: deployment checker (+ hand-off to tool 3) ----

// deployResponse is the checker's answer plus two fields that connect it to
// the auto-patcher: the resolved kind, and whether the patcher can fix it.
type deployResponse struct {
	deploycheck.AnalyzeResponse
	Kind      string `json:"kind"`
	Patchable bool   `json:"patchable"`
}

func (s *Server) deployAnalyze(w http.ResponseWriter, r *http.Request) {
	var req deploycheck.AnalyzeRequest
	if !httpx.Decode(w, r, deploycheck.MaxBodyBytes, &req) {
		return
	}
	req, verr := deploycheck.Validate(req)
	if verr != nil {
		httpx.Error(w, verr.Status, verr.Code, verr.Message)
		return
	}
	kind := req.Kind
	if kind == "auto" {
		kind = deploycheck.InferKind(req.Filename, req.Content)
	}
	res := deploycheck.Analyze(r.Context(), req)

	patchable := false
	if kind == "go" && len(req.Content) <= maxPatchBytes {
		// cheap AST scan, no AI: does the patcher recognise anything to fix?
		if f, err := detector.Detect(req.Content); err == nil && len(f) > 0 {
			patchable = true
		}
	}
	setDetail(r, "kind="+kind+" verdict="+res.Verdict)
	httpx.JSON(w, http.StatusOK, deployResponse{AnalyzeResponse: res, Kind: kind, Patchable: patchable})
}

// ---- tool 3: verified AI auto-patcher ----

const (
	maxPatchBytes = 1 << 20
	maxPatchLines = 1000
)

type patchRequest struct {
	Code string `json:"code"`
}

func countLines(code string) int {
	n := 0
	for _, c := range code {
		if c == '\n' {
			n++
		}
	}
	if len(code) > 0 && code[len(code)-1] != '\n' {
		n++
	}
	return n
}

func (s *Server) patchGenerate(w http.ResponseWriter, r *http.Request) {
	var req patchRequest
	if !httpx.Decode(w, r, maxPatchBytes, &req) {
		return
	}
	if countLines(req.Code) > maxPatchLines {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "code exceeds 1000 lines")
		return
	}
	findings, err := detector.Detect(req.Code)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_code", err.Error())
		return
	}
	if len(findings) == 0 {
		setDetail(r, "findings=0")
		httpx.JSON(w, http.StatusOK, map[string]any{"hunks": []patcher.Hunk{}, "patched": req.Code, "findings": findings})
		return
	}
	// AI budget is only spent once there is something to fix.
	if !s.allowAI(currentUser(r).Username) {
		w.Header().Set("Retry-After", "30")
		httpx.Error(w, http.StatusTooManyRequests, "rate_limited", "AI quota exceeded, try again later")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	patched, hunks, err := ai.Repair(ctx, s.Provider, req.Code, findings)
	if err != nil {
		setDetail(r, "findings="+strconv.Itoa(len(findings))+" patch=rejected")
		httpx.Error(w, http.StatusUnprocessableEntity, "patch_rejected", err.Error())
		return
	}
	setDetail(r, "findings="+strconv.Itoa(len(findings))+" hunks="+strconv.Itoa(len(hunks)))
	httpx.JSON(w, http.StatusOK, map[string]any{"hunks": hunks, "patched": patched, "findings": findings})
}

func (s *Server) patchVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code  string         `json:"code"`
		Hunks []patcher.Hunk `json:"hunks"`
	}
	if !httpx.Decode(w, r, maxPatchBytes, &req) {
		return
	}
	patched, err := patcher.ApplyHunks(req.Code, req.Hunks)
	if err != nil {
		httpx.JSON(w, http.StatusOK, map[string]any{"valid": false, "parses": false, "remainingFindings": []detector.Finding{}, "error": err.Error()})
		return
	}
	// parses and remainingFindings are separate: a file can be valid Go and
	// still contain a vulnerability if the user switched a fix off.
	_, _, parseErr := verifier.Parse(patched)
	remaining := []detector.Finding{}
	if parseErr == nil {
		if found, derr := detector.Detect(patched); derr == nil && found != nil {
			remaining = found
		}
	}
	out := map[string]any{"valid": true, "parses": parseErr == nil, "remainingFindings": remaining, "patched": patched}
	if err := verifier.Verify(req.Code, patched, ""); err != nil {
		out["valid"], out["error"] = false, err.Error()
	}
	httpx.JSON(w, http.StatusOK, out)
}

// ---- administration ----

func (s *Server) auditList(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n <= 0 || n > 500 {
		n = 100
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"events": s.Audit.Recent(n)})
}

func (s *Server) usersList(w http.ResponseWriter, r *http.Request) {
	httpx.JSON(w, http.StatusOK, map[string]any{"users": s.Users.List(), "roles": rbac.Roles()})
}

func (s *Server) userSetRole(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Role rbac.Role `json:"role"`
	}
	if !httpx.Decode(w, r, 1<<10, &req) {
		return
	}
	target := r.PathValue("username")
	switch err := s.Users.SetRole(target, req.Role); {
	case errors.Is(err, auth.ErrNoSuchUser):
		httpx.Error(w, http.StatusNotFound, "not_found", err.Error())
	case err != nil:
		httpx.Error(w, http.StatusBadRequest, "invalid_request", err.Error())
	default:
		setDetail(r, "set "+target+" -> "+string(req.Role))
		httpx.JSON(w, http.StatusOK, map[string]string{"username": target, "role": string(req.Role)})
	}
}
