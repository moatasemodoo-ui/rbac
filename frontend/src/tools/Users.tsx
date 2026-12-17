import { useEffect, useState } from "react";
import { api } from "../api";
import type { UserRow } from "../types";

export default function Users({ me }: { me: string }) {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [roles, setRoles] = useState<string[]>([]);
  const [error, setError] = useState("");
  const load = () => api.users().then((r) => { setUsers(r.users.sort((a, b) => a.username.localeCompare(b.username))); setRoles(r.roles); });
  useEffect(() => { load().catch((e) => setError(e.message)); }, []);

  async function change(username: string, role: string) {
    setError("");
    try { await api.setRole(username, role); await load(); }
    catch (e) { setError(e instanceof Error ? e.message : "failed"); }
  }

  return (
    <section>
      <h2>Users &amp; Roles</h2>
      <p className="muted">A role change applies on the user's very next request; no re-login needed.</p>
      {error && <p className="error" role="alert">{error}</p>}
      <table>
        <thead><tr><th>User</th><th>Role</th></tr></thead>
        <tbody>
          {users.map((u) => (
            <tr key={u.username}>
              <td>{u.username}{u.username === me && <span className="muted"> (you)</span>}</td>
              <td>
                <select value={u.role} onChange={(e) => change(u.username, e.target.value)}>
                  {roles.map((r) => <option key={r} value={r}>{r}</option>)}
                </select>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
