import type { AuditEvent, DeployResult, Hunk, PatchResult, PhishingResult, User, UserRow, VerifyResult } from "./types";

const TOKEN_KEY = "sp_token";

// sessionStorage: the session ends when the tab closes. The token is also
// short-lived (8h) and checked against the live user record on every call.
export const tokenStore = {
  get: () => sessionStorage.getItem(TOKEN_KEY),
  set: (t: string) => sessionStorage.setItem(TOKEN_KEY, t),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
};

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void) { onUnauthorized = fn; }

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const token = tokenStore.get();
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  if (!res.ok) {
    let code = "error", message = `server error: ${res.status}`;
    try {
      const e = await res.json();
      code = e.error?.code ?? code;
      message = e.error?.message ?? message;
    } catch { /* non-JSON error body */ }
    // 401 on a protected call = session is gone. (A wrong password is also
    // 401, but that comes from login(), which does not trigger this.)
    if (res.status === 401 && path !== "/api/auth/login") onUnauthorized();
    throw new ApiError(res.status, code, message);
  }
  return res.json() as Promise<T>;
}

export const api = {
  login: (username: string, password: string) =>
    call<{ token: string; user: User }>("POST", "/api/auth/login", { username, password }),
  me: () => call<User>("GET", "/api/auth/me"),
  phishing: (email: string) => call<PhishingResult>("POST", "/api/phishing/check", { email }),
  deploy: (kind: string, filename: string, content: string) =>
    call<DeployResult>("POST", "/api/deploy/analyze", { kind, filename: filename || undefined, content }),
  patch: (code: string) => call<PatchResult>("POST", "/api/patch/generate", { code }),
  verify: (code: string, hunks: Hunk[]) => call<VerifyResult>("POST", "/api/patch/verify", { code, hunks }),
  audit: () => call<{ events: AuditEvent[] }>("GET", "/api/audit?limit=200"),
  users: () => call<{ users: UserRow[]; roles: string[] }>("GET", "/api/admin/users"),
  setRole: (username: string, role: string) =>
    call<{ username: string; role: string }>("PUT", `/api/admin/users/${encodeURIComponent(username)}/role`, { role }),
};
