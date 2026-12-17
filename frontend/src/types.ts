export type Permission =
  | "phishing:check"
  | "deploy:analyze"
  | "patch:generate"
  | "patch:verify"
  | "audit:read"
  | "users:manage";

export interface User {
  username: string;
  role: string;
  disabled: boolean;
  permissions: Permission[];
}

// ---- phishing ----
export interface Check { id: string; label: string; points: number; max: number; hit: boolean; detail: string }
export interface PhishingResult {
  verdict: "phishing" | "suspicious" | "safe";
  score: number;
  confidence: number;
  aiUsed: boolean;
  checks: Check[];
  reasons: string[];
}

// ---- deployment checker ----
export type DeployVerdict = "BLOCK" | "REVIEW" | "NO_ISSUES_FOUND";
export interface Finding { rule_id: string; severity: "block" | "review"; line: number; title: string; explanation: string; fix: string }
export interface DeployResult {
  verdict: DeployVerdict;
  confidence: number;
  degraded: boolean;
  ai_used: boolean;
  duration_ms: number;
  summary: string;
  findings: Finding[];
  limitations: string;
  kind: string;
  patchable: boolean;
}

// ---- auto-patcher ----
export interface Hunk { id: string; startLine: number; endLine: number; replacement: string }
export interface PatchFinding { id: string; line: number; message: string; severity: string }
export interface PatchResult { hunks: Hunk[]; patched: string; findings: PatchFinding[] }
export interface VerifyResult { valid: boolean; parses: boolean; remainingFindings: PatchFinding[]; patched: string; error?: string }

// ---- admin ----
export interface AuditEvent {
  time: string; username: string; role: string; permission: string;
  method: string; path: string; status: number; outcome: string; detail?: string;
}
export interface UserRow { username: string; role: string; disabled: boolean }
