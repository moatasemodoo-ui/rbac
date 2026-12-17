import { useState } from "react";
import { api } from "../api";
import type { DeployResult } from "../types";

const KINDS = ["auto", "dockerfile", "env", "go", "js", "diff", "config"];
const META = {
  BLOCK: ["✕", "BLOCK — do not deploy", "v-phishing"],
  REVIEW: ["!", "REVIEW — a human must review", "v-suspicious"],
  NO_ISSUES_FOUND: ["✓", "NO ISSUES FOUND", "v-safe"],
} as const;

interface Props {
  canPatch: boolean;
  onSendToPatcher: (code: string) => void;
}

export default function Deploy({ canPatch, onSendToPatcher }: Props) {
  const [kind, setKind] = useState("auto");
  const [filename, setFilename] = useState("");
  const [content, setContent] = useState("");
  const [submitted, setSubmitted] = useState("");
  const [result, setResult] = useState<DeployResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function run() {
    setBusy(true); setError(""); setResult(null);
    try { setResult(await api.deploy(kind, filename, content)); setSubmitted(content); }
    catch (e) { setError(e instanceof Error ? e.message : "request failed"); }
    finally { setBusy(false); }
  }

  const m = result ? META[result.verdict] : null;
  return (
    <section>
      <h2>Deployment Security Checker</h2>
      <p className="muted">Paste a diff or config (Dockerfile, .env, Go or JS). Verdicts fail closed: uncertainty never approves.</p>
      <div className="row">
        <label>Kind<select value={kind} onChange={(e) => setKind(e.target.value)}>{KINDS.map((k) => <option key={k}>{k}</option>)}</select></label>
        <label>Filename (optional)<input value={filename} maxLength={120} onChange={(e) => setFilename(e.target.value)} placeholder="Dockerfile, db.go …" /></label>
      </div>
      <textarea rows={12} value={content} onChange={(e) => setContent(e.target.value)} spellCheck={false} placeholder="Paste content…" />
      <div className="row"><button onClick={run} disabled={busy || !content.trim()}>{busy ? "Analysing…" : "Analyse"}</button></div>
      {error && <p className="error" role="alert">{error}</p>}
      {result && m && (
        <div className="card result" aria-live="polite">
          <div className={`verdict ${m[2]}`}><span aria-hidden>{m[0]}</span> {m[1]}</div>
          {result.degraded && <p className="banner">Degraded: the AI layer could not complete, so this is capped at REVIEW and is not a clearance.</p>}
          <p>{result.summary}</p>
          <p className="muted">Detected kind: {result.kind} · AI {result.ai_used ? `${result.confidence}% confident` : "not used"} · {result.duration_ms} ms</p>
          {result.findings.map((f, i) => (
            <div key={i} className="finding">
              <code>{f.rule_id}</code> <span className={`sev sev-${f.severity}`}>{f.severity}</span> <span className="muted">line {f.line}</span>
              <p><strong>{f.title}</strong> — {f.explanation}</p>
              <p className="muted">Fix: {f.fix}</p>
            </div>
          ))}
          {result.patchable && canPatch && (
            <div className="handoff">
              <p>The Auto-Patcher recognises vulnerabilities it can fix in this Go code.</p>
              <button onClick={() => onSendToPatcher(submitted)}>Send to Auto-Patcher →</button>
            </div>
          )}
          {result.patchable && !canPatch && <p className="muted">An automatic fix exists, but your role cannot use the Auto-Patcher.</p>}
          <p className="muted"><strong>Limitations:</strong> {result.limitations}</p>
        </div>
      )}
    </section>
  );
}
