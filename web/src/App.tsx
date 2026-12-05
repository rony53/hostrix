import { useCallback, useEffect, useState } from "react";
import { api, ApiError, setCsrf, User } from "./api";
import Login from "./pages/Login";
import Home from "./pages/Home";
import UserHome from "./pages/UserHome";
import ServerStatus from "./pages/ServerStatus";
import PhpVersions from "./pages/PhpVersions";
import Update from "./pages/Update";
import ServerNames from "./pages/ServerNames";
import PhpIni from "./pages/PhpIni";
import Cron from "./pages/Cron";
import Backups from "./pages/Backups";
import Apps from "./pages/Apps";
import Git from "./pages/Git";
import { DomainFocus, Page, pageTitles, sectionsFor } from "./nav";
import Accounts from "./pages/Accounts";
import AddUser from "./pages/AddUser";
import Packages from "./pages/Packages";
import ResellerPackages from "./pages/ResellerPackages";
import Security from "./pages/Security";
import Domains from "./pages/Domains";
import Files from "./pages/Files";
import Databases from "./pages/Databases";
import Dns from "./pages/Dns";
import Access from "./pages/Access";
import Mail from "./pages/Mail";
import MailRouting from "./pages/MailRouting";
import MailReplies from "./pages/MailReplies";
import MailSpam from "./pages/MailSpam";
import MxRecords from "./pages/MxRecords";
import ApiAccess from "./pages/ApiAccess";
import ApiDocs from "./pages/ApiDocs";
import Usage from "./pages/Usage";
import Protection from "./pages/Protection";
import ModSecurity from "./pages/ModSecurity";
import { access } from "./apiAccess";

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

// A one-time sign-in link: the secret is in the fragment. It is read once, outside the component,
// because the link works only once and React may run effects twice.
function takeLoginLink(): Promise<string> | undefined {
  if (window.location.pathname !== "/login-link") return undefined;
  const secret = window.location.hash.slice(1);
  window.history.replaceState(null, "", "/");
  return access.useLoginLink(secret).then(() => "", (e) => (e instanceof Error ? e.message : "the sign-in link did not work"));
}
const loginLink = takeLoginLink();

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);
  const [page, setPage] = useState<Page>("dashboard");
  const [dark, toggleDark] = useTheme();
  const [menuOpen, setMenuOpen] = useState(false);
  const [focus, setFocus] = useState<DomainFocus>();
  const [domainId, setDomainId] = useState<number>();
  const [notice, setNotice] = useState("");
  const [added, setAdded] = useState<{ note: string; manage?: number }>(); // result of "Add new user"

  useEffect(() => {
    Promise.resolve(loginLink)
      .then((problem) => { if (problem) setNotice(problem); return api.me(); })
      .then((r) => { setCsrf(r.csrf_token); setUser(r.user); }).catch(() => undefined).finally(() => setReady(true));
  }, []);

  // All tabs of one browser share the session. If another tab signed in as someone else (or out),
  // this tab must not keep showing the old identity and then fail with "no permission".
  const shownId = user?.id;
  useEffect(() => {
    if (shownId === undefined) return;
    let alive = true;
    const check = () => {
      api.me().then((r) => {
        if (!alive) return;
        setCsrf(r.csrf_token);
        if (r.user.id === shownId) return;
        setUser(r.user); setPage("dashboard"); setFocus(undefined); setDomainId(undefined);
        setNotice(`This browser is now signed in as ${r.user.username} (${r.user.role}), because that account signed in from another tab. To switch back, sign out and sign in again. Use a private window to work with two accounts.`);
      }).catch((e) => { if (alive && e instanceof ApiError && e.status === 401) setUser(null); });
    };
    check();
    window.addEventListener("focus", check);
    return () => { alive = false; window.removeEventListener("focus", check); };
  }, [shownId, page]);

  const onLogin = useCallback((u: User, token: string) => { setCsrf(token); setNotice(""); setUser(u); setPage("dashboard"); setFocus(undefined); setDomainId(undefined); }, []);
  const logout = async () => { try { await api.logout(); } finally { setUser(null); } };

  const shell = "min-h-screen bg-slate-100 text-slate-900 dark:bg-slate-900 dark:text-slate-100";
  if (!ready) return <div className={shell} />;
  if (!user) return (
    <div className={shell}>
      {notice && <p role="alert" className="mx-auto max-w-md p-3 text-center text-sm text-red-600 dark:text-red-400">{notice}</p>}
      <Login onLogin={onLogin} />
    </div>
  );

  const isAdmin = user.role === "admin";
  const canManage = isAdmin || user.role === "reseller";
  const menu = [...new Set<Page>(["dashboard", ...sectionsFor(user.role).flatMap((x) => x.tiles.map((t) => t.page))])];
  const go = (p: Page, f?: DomainFocus) => { setAdded(undefined); setFocus(f); setPage(p); setMenuOpen(false); window.scrollTo(0, 0); };
  const headBtn = "rounded bg-sky-900/60 px-3 py-1.5 text-sm text-white hover:bg-sky-900";

  return (
    <div className={shell}>
      <header className="bg-sky-700 text-white dark:bg-sky-950">
        <div className="mx-auto flex max-w-[1500px] flex-wrap items-center gap-2 px-4 py-3">
          <button className="flex items-center gap-2" onClick={() => go("dashboard")} aria-label="RonBD dashboard">
            <svg viewBox="0 0 24 24" className="h-8 w-8" aria-hidden="true" fill="currentColor"><path d="M12 2l9 5v10l-9 5-9-5V7zM8.500 7.800v8.400h2.400v-2.900h1.200l1.800 2.900h2.800l-2.100-3.200c1.200-.4 1.900-1.4 1.900-2.500 0-1.7-1.3-2.7-3.300-2.7zM10.900 9.700h2c.8 0 1.200.4 1.200 1s-.4 1-1.200 1h-2z" fillRule="evenodd" /></svg>
            <span className="text-left leading-tight"><span className="block text-lg font-bold">RonBD</span><span className="block text-[10px] uppercase tracking-widest opacity-80">web control panel</span></span>
          </button>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <div className="relative" onKeyDown={(e) => e.key === "Escape" && setMenuOpen(false)}>
              <button className={headBtn} onClick={() => setMenuOpen((o) => !o)} aria-expanded={menuOpen}>☰ Menu</button>
              {menuOpen && (
                <nav aria-label="Main" className="absolute right-0 z-30 mt-1 w-52 rounded border border-slate-200 bg-white py-1 text-slate-900 shadow-lg dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100">
                  {menu.map((p) => <button key={p} onClick={() => go(p)} aria-current={page === p ? "page" : undefined}
                    className={`block w-full px-4 py-2 text-left text-sm hover:bg-sky-50 dark:hover:bg-slate-700 ${page === p ? "font-semibold" : ""}`}>{pageTitles[p]}</button>)}
                </nav>
              )}
            </div>
            <button className={headBtn} onClick={toggleDark} aria-label="Toggle dark mode">{dark ? "Light" : "Dark"}</button>
            <span className="hidden text-sm sm:inline">Hello, <strong>{user.username}</strong> ({user.role})</span>
            <button className={headBtn} onClick={logout}>Sign out</button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-[1500px] px-4 py-4">
        <nav aria-label="Breadcrumb" className="mb-3 text-xs">
          <button className="text-sky-700 hover:underline dark:text-sky-300" onClick={() => go("dashboard")}>Dashboard</button>
          {page === "adduser" && <span> / <button className="text-sky-700 hover:underline dark:text-sky-300" onClick={() => go("accounts")}>Accounts</button></span>}
          {page !== "dashboard" && <span> / {pageTitles[page]}</span>}
        </nav>
        {notice && <p role="alert" className="mb-3 rounded border border-amber-400 bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-200">{notice}</p>}
        {page === "dashboard" && (user.role === "user"
          ? <UserHome me={user} go={go} domainId={domainId} setDomainId={setDomainId} />
          : <Home me={user} go={go} />)}
        {page === "protection" && isAdmin && <Protection />}
        {page === "waf" && <ModSecurity me={user} onServerProtection={isAdmin ? () => go("protection") : undefined} />}
        {page === "status" && isAdmin && <ServerStatus />}
        {page === "phpversions" && isAdmin && <PhpVersions />}
        {page === "update" && isAdmin && <Update />}
        {page === "servernames" && isAdmin && <ServerNames />}
        {page === "php" && <PhpIni me={user} />}
        {page === "cron" && <Cron me={user} />}
        {page === "backups" && <Backups me={user} />}
        {page === "apps" && <Apps me={user} />}
        {page === "git" && <Git me={user} />}
        {page === "accounts" && <Accounts me={user} go={go} added={added} />}
        {page === "adduser" && canManage && <AddUser me={user} onDone={(note, manage) => { go("accounts"); setAdded({ note, manage }); }} />}
        {page === "packages" && canManage && <Packages me={user} />}
        {page === "resellerpackages" && isAdmin && <ResellerPackages />}
        {page === "domains" && <Domains me={user} focus={focus} />}
        {page === "files" && <Files me={user} dark={dark} />}
        {page === "databases" && <Databases me={user} />}
        {page === "dns" && <Dns me={user} />}
        {page === "access" && <Access me={user} />}
        {page === "mail" && <Mail me={user} />}
        {(page === "forwarders" || page === "lists") && <MailRouting me={user} kind={page} onMail={() => go("mail")} />}
        {(page === "autoresponders" || page === "vacation") && <MailReplies me={user} kind={page === "vacation" ? "vacation" : "autoresponder"} onMail={() => go("mail")} />}
        {page === "spam" && <MailSpam me={user} onMail={() => go("mail")} />}
        {page === "mx" && <MxRecords me={user} />}
        {page === "api" && <ApiAccess me={user} onDocs={() => go("apidocs")} />}
        {page === "apidocs" && <ApiDocs onTokens={() => go("api")} />}
        {page === "usage" && <Usage me={user} />}
        {page === "security" && <Security me={user} onChanged={() => api.me().then((r) => setUser(r.user))} />}
      </main>
    </div>
  );
}
