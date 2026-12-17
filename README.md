# Security Platform

Three security tools merged into one platform with role-based access control (RBAC):

| Tool | What it does | Origin |
| --- | --- | --- |
| Phishing Checker | Email text -> verdict, score, signals | `phishing-checker` |
| Deployment Checker | Diff/config -> BLOCK / REVIEW / NO_ISSUES_FOUND (fail-closed) | `deployment-security-checker` |
| Auto-Patcher | Vulnerable Go code -> AI fixes the verifier has proven | `verified-ai-security-auto-patcher` |

Backend: Go, standard library only. Frontend: React + TypeScript (Vite).

## How the tools work together

Before the merge the three projects were independent: each ran its own server on `:8080` and its own UI on `:5173`, with its own error format, its own AI-provider code and its own rate limiter, and there was no notion of a user. Now:

- **One server, one login, one UI.** Each tool is a package behind a route; the browser talks to one origin.
- **One hand-off between tools.** The Deployment Checker resolves the kind of a submission; for Go code it also runs the Auto-Patcher's AST detector (cheap, no AI) and returns `patchable: true`. The UI then offers "Send to Auto-Patcher", which loads the same code into the patcher. The hand-off only appears for users who hold `patch:generate`.
- **Shared platform services.** Authentication, the RBAC check, the audit log, the unified error format (`{"error":{"code","message"}}`) and per-user AI quotas are written once and used by every tool.
- **Shared design rule.** Submissions (emails, code, configs) are never stored or logged, in any tool and in the audit log.

## Structure

```
backend/
  cmd/server/main.go        wiring, demo users, :8080
  internal/
    rbac/                   roles, permissions, Can()           <- the policy
    auth/                   users, PBKDF2 passwords, signed tokens
    audit/                  bounded in-memory log (metadata only)
    httpx/                  JSON + unified errors + strict decoding
    api/                    routes, auth/RBAC middleware, handlers <- the enforcement
    phishing/               tool 1 (rules + AI), unchanged logic
    deploycheck/            tool 2 (rules + AI), HTTP layer removed
    autopatch/              tool 3 (detector, ai, verifier, patcher, quota)
frontend/src/
  App.tsx                   login gate + tabs filtered by permission
  tools/                    one file per tool + Audit + Users
```

## RBAC

A **permission** is `<tool>:<action>`. A **role** is a fixed set of permissions. A user has one role.

| Permission | employee | developer | security_engineer | admin |
| --- | :-: | :-: | :-: | :-: |
| `phishing:check` | x |  | x | x |
| `deploy:analyze` |  | x | x | x |
| `patch:generate` (spends AI quota) |  | x | x | x |
| `patch:verify` |  | x | x | x |
| `audit:read` |  |  | x | x |
| `users:manage` |  |  |  | x |

Request flow for every protected route (`internal/api/api.go`):

```
request -> valid token? (else 401) -> role holds the route's permission? (else 403) -> handler
                                   \-> every outcome, including 401/403, goes to the audit log
```

Rules the implementation follows:

- **Enforced on the server.** The UI hides tabs a role cannot use, but that is only convenience; calling the API directly gives the same 403.
- **Deny by default.** An unknown role or an unlisted permission is refused. A route with no declared permission cannot be registered through `require()`.
- **Roles are read on every request**, not stored in the token. Changing a role, or disabling a user, takes effect on the next request with the old token.
- **Least privilege per tool.** An employee can check email but cannot send code to the patcher; a developer cannot read the audit log.
- **Separate AI budgets.** AI calls cost money, so each user gets 10/min and the platform 30/min; one user cannot drain everyone's quota.
- **Admin safety.** The last admin cannot be demoted; unknown roles are rejected.
- **Authentication.** PBKDF2-SHA256 passwords (120k iterations, per-user salt), constant-time comparison, a hash is computed even for unknown users (no username enumeration by timing), and a username is locked for a minute after 5 failures. Tokens are HMAC-SHA256-signed with an 8-hour expiry.

To add a permission: add the constant and put it in the roles that need it (`internal/rbac/rbac.go`), then register the route with `s.require(rbac.YourPermission, handler)`.

## Run

```bash
# backend (Go 1.24+)
cd backend
export GROQ_API_KEY=...            # optional: without it the patcher uses a stub
export GEMINI_API_KEY=...          # optional: second AI provider for tools 1 and 2
export PLATFORM_TOKEN_SECRET=...   # optional: otherwise random, sessions end on restart
export PLATFORM_DEMO_PASSWORD=...  # optional: otherwise a random password per demo user is printed at startup
go run ./cmd/server                # :8080

# frontend
cd frontend && npm install && npm run dev   # http://localhost:5173 (proxies /api to :8080)
```

Demo users: `admin` (admin), `sara` (security_engineer), `omar` (developer), `lina` (employee). No password is written in the source.

## Tests

```bash
cd backend && go test ./... -count=1
```

The original packages keep their own tests. `internal/api` adds the platform tests: the full role x route matrix with the expected answers written out by hand (not derived from the role table, so a wrong policy cannot make the test pass), 401 for missing/forged tokens, login lockout, immediate effect of role changes, no self-promotion, last-admin protection, audit entries for denials without any submitted content, the deploy -> patch hand-off, and per-user AI quotas.

## Known limits

- Users, tokens and the audit log live in memory: restarting the server resets them. A real deployment needs a store (the interfaces are small: `auth.Store`, `audit.Log`).
- One role per user. Multiple roles or per-resource rules would extend `rbac`, not the handlers.
- The Groq/Gemini client code still exists separately in `phishing`, `deploycheck` and `autopatch/ai`; merging it into one shared provider chain is the natural next refactor.
- Rate limiting and lockout are per process; several instances need a shared store.
- The token is kept in `sessionStorage`; moving it to an `HttpOnly` cookie would remove it from reach of any future XSS.
# rbac
