import { useEffect, useState } from "react";
import { api } from "../api";
import type { AuditEvent } from "../types";

export default function Audit() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [error, setError] = useState("");
  const load = () => api.audit().then((r) => setEvents(r.events)).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);
  return (
    <section>
      <h2>Audit Log</h2>
      <p className="muted">Who did what, including refused attempts. Submitted content is never recorded.</p>
      <div className="row"><button className="ghost" onClick={load}>Refresh</button></div>
      {error && <p className="error">{error}</p>}
      <table>
        <thead><tr><th>Time</th><th>User</th><th>Role</th><th>Permission</th><th>Route</th><th>Status</th><th>Outcome</th><th>Detail</th></tr></thead>
        <tbody>
          {events.map((e, i) => (
            <tr key={i} className={e.outcome !== "allowed" ? "denied" : ""}>
              <td>{new Date(e.time).toLocaleTimeString()}</td><td>{e.username}</td><td>{e.role}</td>
              <td>{e.permission || "—"}</td><td>{e.method} {e.path}</td><td>{e.status}</td><td>{e.outcome}</td><td>{e.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
