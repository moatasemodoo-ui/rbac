import { useEffect, useState } from "react";
import { api } from "../api";
import type { Hunk, PatchFinding } from "../types";
import DiffView from "./DiffView";

const EXAMPLE = `package main\n\nfunc GetUser(id string) {\n\tdb.QueryRow("SELECT name FROM users WHERE id = '" + id + "'")\n}`;

export default function Patcher({ seed, canVerify }: { seed: string | null; canVerify: boolean }) {
  const [code, setCode] = useState(seed ?? EXAMPLE);
  const [hunks, setHunks] = useState<Hunk[]>([]);
  const [findings, setFindings] = useState<PatchFinding[]>([]);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [patched, setPatched] = useState("");
  const [valid, setValid] = useState<boolean | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  // code arriving from the Deployment Checker replaces the editor content
  useEffect(() => { if (seed !== null) { setCode(seed); reset(); } }, [seed]);

  function reset() { setHunks([]); setFindings([]); setSelected({}); setPatched(""); setValid(null); }

  async function fix() {
    setBusy(true); setError(""); reset();
    try {
      const r = await api.patch(code);
      setHunks(r.hunks); setFindings(r.findings); setPatched(r.patched);
      setSelected(Object.fromEntries(r.hunks.map((h) => [h.id, true])));
      if (r.hunks.length === 0) setError("No fixable vulnerabilities found.");
      else if (canVerify) {
        const v = await api.verify(code, r.hunks);
        setPatched(v.patched ?? r.patched); setValid(v.valid); setError(v.error ?? "");
      }
    } catch (e) { setError(e instanceof Error ? e.message : "request failed"); }
    finally { setBusy(false); }
  }

  async function toggle(id: string) {
    const next = { ...selected, [id]: !selected[id] };
    setSelected(next);
    if (!canVerify) return;
    try {
      const v = await api.verify(code, hunks.filter((h) => next[h.id]));
      setPatched(v.patched ?? ""); setValid(v.valid); setError(v.error ?? "");
    } catch (e) { setError(e instanceof Error ? e.message : "request failed"); }
  }

  function exportFile() {
    if (valid !== true) return;
    const url = URL.createObjectURL(new Blob([patched], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url; a.download = "patched.go"; a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section>
      <h2>Verified AI Auto-Patcher (Go)</h2>
      <p className="muted">The AI proposes; the verifier decides. A patch is shown only if it parses, removes the vulnerability and keeps every signature.</p>
      <textarea rows={10} value={code} onChange={(e) => setCode(e.target.value)} spellCheck={false} />
      <div className="row"><button onClick={fix} disabled={busy || !code.trim()}>{busy ? "Fixing…" : "Fix with AI"}</button></div>
      {error && <p className="error" role="alert">{error}</p>}
      {findings.length > 0 && (
        <ul className="muted">{findings.map((f, i) => <li key={i}><code>{f.id}</code> line {f.line}: {f.message}</li>)}</ul>
      )}
      {hunks.length > 0 && (
        <div>
          <h3>Fixes</h3>
          {hunks.map((h) => (
            <label key={h.id} className="hunk">
              <input type="checkbox" checked={!!selected[h.id]} onChange={() => toggle(h.id)} />
              <code>{h.id}</code> <span className="muted">lines {h.startLine}–{h.endLine}</span>
            </label>
          ))}
        </div>
      )}
      {patched && hunks.length > 0 && (
        <div>
          <h3>Diff</h3>
          {valid === true && <p className="ok">Valid patch — no vulnerabilities remain.</p>}
          {valid === false && <p className="error">Invalid combination — vulnerabilities remain.</p>}
          <DiffView original={code} patched={patched} />
          <div className="row"><button className="ghost" onClick={exportFile} disabled={valid !== true}>Export patched file</button></div>
        </div>
      )}
    </section>
  );
}
