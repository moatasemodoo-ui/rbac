import { useCallback, useEffect, useState } from "react";
import { api, setUnauthorizedHandler, tokenStore } from "./api";
import type { Permission, User } from "./types";
import Login from "./tools/Login";
import Phishing from "./tools/Phishing";
import Deploy from "./tools/Deploy";
import Patcher from "./tools/Patcher";
import Audit from "./tools/Audit";
import Users from "./tools/Users";

type TabId = "phishing" | "deploy" | "patch" | "audit" | "users";

// Each tab declares the permission that unlocks it. This only decides what
// is SHOWN; the Go server enforces the same rule on every request, so
// hiding a tab is convenience, never security.
const TABS: { id: TabId; label: string; perm: Permission }[] = [
  { id: "phishing", label: "Phishing Checker", perm: "phishing:check" },
  { id: "deploy", label: "Deployment Checker", perm: "deploy:analyze" },
  { id: "patch", label: "Auto-Patcher", perm: "patch:generate" },
  { id: "audit", label: "Audit Log", perm: "audit:read" },
  { id: "users", label: "Users & Roles", perm: "users:manage" },
];

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState(!!tokenStore.get());
  const [tab, setTab] = useState<TabId | null>(null);
  // code handed from the Deployment Checker to the Auto-Patcher
  const [patchSeed, setPatchSeed] = useState<string | null>(null);

  const logout = useCallback(() => {
    tokenStore.clear();
    setUser(null);
    setTab(null);
    setPatchSeed(null);
  }, []);

  useEffect(() => { setUnauthorizedHandler(logout); }, [logout]);

  // restore a session after a page reload
  useEffect(() => {
    if (!tokenStore.get()) return;
    api.me().then(setUser).catch(() => tokenStore.clear()).finally(() => setChecking(false));
  }, []);

  if (checking) return <p className="center muted">Loading…</p>;
  if (!user) return <Login onLogin={(u) => { setUser(u); setTab(null); }} />;

  const visible = TABS.filter((t) => user.permissions.includes(t.perm));
  const active = tab && visible.some((t) => t.id === tab) ? tab : visible[0]?.id;
  const can = (p: Permission) => user.permissions.includes(p);

  return (
    <div className="shell">
      <header className="topbar">
        <h1>Security Platform</h1>
        <div className="who">
          <span className="role-badge">{user.role.replace("_", " ")}</span>
          <span>{user.username}</span>
          <button className="ghost" onClick={logout}>Sign out</button>
        </div>
      </header>

      <nav className="tabs" aria-label="Tools">
        {visible.map((t) => (
          <button key={t.id} className={t.id === active ? "tab active" : "tab"} onClick={() => setTab(t.id)}>
            {t.label}
          </button>
        ))}
      </nav>

      <main>
        {!active && <p className="muted">Your role has no tools assigned. Ask an administrator.</p>}
        {active === "phishing" && <Phishing />}
        {active === "deploy" && (
          <Deploy
            canPatch={can("patch:generate")}
            onSendToPatcher={(code) => { setPatchSeed(code); setTab("patch"); }}
          />
        )}
        {active === "patch" && <Patcher seed={patchSeed} canVerify={can("patch:verify")} />}
        {active === "audit" && <Audit />}
        {active === "users" && <Users me={user.username} />}
      </main>
    </div>
  );
}
