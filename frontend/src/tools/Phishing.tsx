import { useState } from "react";
import { api } from "../api";
import type { PhishingResult } from "../types";

const LABEL = { phishing: "Potential phishing", suspicious: "Suspicious", safe: "Safe" } as const;
const ADVICE = {
  phishing: ["Do not click links or open attachments.", "Do not reply to the sender.", "Report it to your security team, then delete it."],
  suspicious: ["Do not click links in the message.", "Open the official site directly instead.", "Confirm with the sender through another channel."],
  safe: ["No red flags found. Still confirm the sender before acting on links or payment requests."],
} as const;

export default function Phishing() {
  const [email, setEmail] = useState("");
  const [result, setResult] = useState<PhishingResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function run() {
    setBusy(true); setError(""); setResult(null);
    try { setResult(await api.phishing(email)); }
    catch (e) { setError(e instanceof Error ? e.message : "request failed"); }
    finally { setBusy(false); }
  }

  return (
    <section>
      <h2>Phishing Email Checker</h2>
      <p className="muted">Paste a suspicious email. Nothing you paste is stored.</p>
      <textarea rows={10} value={email} onChange={(e) => setEmail(e.target.value)} spellCheck={false} placeholder="Paste the full email text here…" />
      <div className="row"><button onClick={run} disabled={busy || !email.trim()}>{busy ? "Checking…" : "Check email"}</button></div>
      {error && <p className="error" role="alert">{error}</p>}
      {result && (
        <div className="card result" aria-live="polite">
          <div className={`verdict v-${result.verdict}`}>{LABEL[result.verdict]} · score {result.score}/100</div>
          <p className="muted">Confidence {result.confidence}% · AI layer {result.aiUsed ? "used" : "not used (rules only)"}</p>
          {result.reasons.length > 0 && <ul>{result.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>}
          <div className="grid">
            {result.checks.map((c) => (
              <div key={c.id} className={c.hit ? "check hit" : "check"}>
                <strong>{c.label}</strong> <span>{c.points}/{c.max}</span>
                <p className="muted">{c.detail}</p>
              </div>
            ))}
          </div>
          <h3>What to do now</h3>
          <ul>{ADVICE[result.verdict].map((a, i) => <li key={i}>{a}</li>)}</ul>
        </div>
      )}
    </section>
  );
}
