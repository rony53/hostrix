import { useCallback, useEffect, useState } from "react";
import { api, setCsrf, User } from "./api";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Accounts from "./pages/Accounts";
import Packages from "./pages/Packages";
import Security from "./pages/Security";
import Domains from "./pages/Domains";
import Files from "./pages/Files";
import Databases from "./pages/Databases";
import Dns from "./pages/Dns";
import Access from "./pages/Access";

type Page = "dashboard" | "accounts" | "packages" | "domains" | "files" | "databases" | "dns" | "access" | "security";

function useTheme() {
  const [dark, setDark] = useState(() => {
    try { const v = localStorage.getItem("theme"); if (v) return v === "dark"; } catch { /* storage blocked */ }
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  });
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    try { localStorage.setItem("theme", dark ? "dark" : "light"); } catch { /* ignore */ }
  }, [dark]);
  return [dark, () => setDark((d) => !d)] as const;
}

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);
  const [page, setPage] = useState<Page>("dashboard");
  const [dark, toggleDark] = useTheme();

  useEffect(() => {
    api.me().then((r) => { setCsrf(r.csrf_token); setUser(r.user); }).catch(() => undefined).finally(() => setReady(true));
  }, []);

  const onLogin = useCallback((u: User, token: string) => { setCsrf(token); setUser(u); setPage(u.role === "admin" ? "dashboard" : "accounts"); }, []);
  const logout = async () => { try { await api.logout(); } finally { setUser(null); } };

  const shell = "min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-900 dark:text-slate-100";
  if (!ready) return <div className={shell} />;
  if (!user) return <div className={shell}><Login onLogin={onLogin} /></div>;

  const isAdmin = user.role === "admin";
  const canManage = isAdmin || user.role === "reseller";
  const tabs: [Page, string, boolean][] = [
    ["dashboard", "Dashboard", isAdmin], ["accounts", "Accounts", true], ["packages", "Packages", canManage],
    ["domains", "Domains", true], ["files", "Files", true],
    ["databases", "Databases", true], ["dns", "DNS", true], ["access", "FTP/SSH", true], ["security", "Security", true],
  ];

  return (
    <div className={shell}>
      <header className="border-b border-slate-200 bg-white dark:border-slate-700 dark:bg-slate-800">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-3 px-4 py-3">
          <span className="text-lg font-semibold">Hostrix</span>
          <nav className="flex flex-wrap gap-1" aria-label="Main">
            {tabs.filter((t) => t[2]).map(([id, label]) => (
              <button key={id} onClick={() => setPage(id)} aria-current={page === id ? "page" : undefined}
                className={`rounded-md px-3 py-1.5 text-sm ${page === id ? "bg-indigo-600 text-white" : "hover:bg-slate-100 dark:hover:bg-slate-700"}`}>{label}</button>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-2 text-sm">
            <span className="hidden sm:inline text-slate-500 dark:text-slate-400">{user.username} ({user.role})</span>
            <button className="btn-ghost" onClick={toggleDark} aria-label="Toggle dark mode">{dark ? "Light" : "Dark"}</button>
            <button className="btn-ghost" onClick={logout}>Sign out</button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-6">
        {page === "dashboard" && isAdmin && <Dashboard />}
        {page === "accounts" && <Accounts me={user} />}
        {page === "packages" && canManage && <Packages />}
        {page === "domains" && <Domains me={user} />}
        {page === "files" && <Files me={user} dark={dark} />}
        {page === "databases" && <Databases me={user} />}
        {page === "dns" && <Dns me={user} />}
        {page === "access" && <Access me={user} />}
        {page === "security" && <Security me={user} onChanged={() => api.me().then((r) => setUser(r.user))} />}
      </main>
    </div>
  );
}
