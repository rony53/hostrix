import { FormEvent, KeyboardEvent, useState } from "react";
import { api, ApiError, User } from "../api";

// What the panel looks after, drawn as the units of one server rack.
const units = ["Websites and domains", "Databases", "DNS zones", "Files, FTP and SSH", "Node.js apps and Git deploy", "Backups and cron jobs"];

const credit = "Open-source hosting control panel, powered by Mahbub Hasan";

// The two ports serve different people; say which door this is.
const panelName = () => ({ "2083": "Customer panel", "2087": "Administrator panel" })[window.location.port] ?? "Control panel";

const field = "w-full rounded-lg border border-slate-300 bg-white px-3.5 py-3 text-base outline-none transition-colors focus:border-sky-600 focus:ring-4 focus:ring-sky-600/15 dark:border-slate-600 dark:bg-slate-800 dark:focus:border-sky-400 dark:focus:ring-sky-400/20";
const fieldLabel = "mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-200";

function Logo({ className }: { className: string }) {
  return <svg viewBox="0 0 24 24" className={className} aria-hidden="true" fill="currentColor"><path d="M12 2l9 5v10l-9 5-9-5V7zM8.500 7.800v8.400h2.400v-2.900h1.200l1.800 2.900h2.800l-2.100-3.200c1.200-.4 1.900-1.4 1.900-2.500 0-1.7-1.3-2.7-3.300-2.7zM10.900 9.700h2c.8 0 1.200.4 1.200 1s-.4 1-1.200 1h-2z" fillRule="evenodd" /></svg>;
}

function Rack() {
  return (
    <ul className="w-full max-w-md rounded-2xl border border-white/10 bg-black/20 p-2" aria-label="What you can manage">
      {units.map((name, i) => (
        <li key={name} className="flex items-center gap-3 border-b border-white/10 px-3 py-3.5 last:border-0">
          <span className="rack-led h-2 w-2 shrink-0 rounded-full bg-emerald-400 shadow-[0_0_8px_2px_rgba(52,211,153,0.55)]" style={{ animationDelay: `${150 + i * 110}ms` }} aria-hidden="true" />
          <span className="text-sm">{name}</span>
          <span className="ml-auto flex gap-1" aria-hidden="true">{[0, 1, 2, 3, 4].map((n) => <span key={n} className="h-4 w-1 rounded-full bg-white/15" />)}</span>
        </li>
      ))}
    </ul>
  );
}

export default function Login({ onLogin }: { onLogin: (u: User, csrf: string) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [needTotp, setNeedTotp] = useState(false);
  const [reveal, setReveal] = useState(false);
  const [caps, setCaps] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [adminUrl, setAdminUrl] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(""); setAdminUrl("");
    try {
      const r = await api.login(username, password, needTotp ? totp : undefined);
      onLogin(r.user, r.csrf_token);
    } catch (err) {
      if (err instanceof ApiError && err.code === "totp_required") setNeedTotp(true);
      else setError(err instanceof Error ? err.message : "Sign-in failed");
      if (err instanceof ApiError && err.adminPort) setAdminUrl(`https://${window.location.hostname}:${err.adminPort}/`);
    } finally { setBusy(false); }
  }
  const watchCaps = (e: KeyboardEvent<HTMLInputElement>) => setCaps(e.getModifierState?.("CapsLock") ?? false);

  return (
    <div className="grid min-h-screen grid-rows-[auto_1fr] bg-white dark:bg-slate-900 lg:grid-cols-[1.1fr_1fr] lg:grid-rows-1">
      <aside className="flex flex-col justify-between gap-10 bg-[#0b3552] px-6 py-6 text-white dark:bg-[#08263c] lg:px-14 lg:py-12">
        <div className="flex items-center gap-3">
          <Logo className="h-9 w-9 text-sky-300" />
          <span className="text-2xl font-bold tracking-tight">RonBD</span>
        </div>
        <div className="hidden space-y-8 lg:block">
          <h2 className="max-w-md text-4xl font-semibold leading-tight tracking-tight xl:text-5xl">Your whole server, one sign-in.</h2>
          <Rack />
        </div>
        <p className="hidden text-sm text-sky-200/80 lg:block">{credit}</p>
      </aside>

      <main className="flex items-start justify-center px-6 py-10 lg:items-center">
        <form onSubmit={submit} className="w-full max-w-sm space-y-5" aria-label="Sign in">
          <div className="space-y-2">
            <h1 className="text-3xl font-semibold tracking-tight">Sign in</h1>
            <p className="text-sm text-slate-500 dark:text-slate-400">{panelName()} on <span className="break-all font-medium text-slate-700 dark:text-slate-200">{window.location.hostname}</span></p>
          </div>
          <div>
            <label className={fieldLabel} htmlFor="u">Username</label>
            <input id="u" className={field} autoComplete="username" autoCapitalize="none" spellCheck={false} value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
          </div>
          <div>
            <label className={fieldLabel} htmlFor="p">Password</label>
            <div className="relative">
              <input id="p" className={`${field} pr-20`} type={reveal ? "text" : "password"} autoComplete="current-password" value={password}
                onChange={(e) => setPassword(e.target.value)} onKeyUp={watchCaps} onKeyDown={watchCaps} onBlur={() => setCaps(false)} required />
              <button type="button" className="absolute inset-y-1.5 right-1.5 rounded-md px-3 text-sm font-medium text-sky-700 hover:bg-sky-50 dark:text-sky-300 dark:hover:bg-slate-700"
                onClick={() => setReveal((v) => !v)} aria-pressed={reveal} aria-controls="p">{reveal ? "Hide" : "Show"}</button>
            </div>
            {caps && <p role="status" className="mt-1.5 text-sm text-amber-700 dark:text-amber-400">Caps Lock is on.</p>}
          </div>
          {needTotp && (
            <div>
              <label className={fieldLabel} htmlFor="t">Authentication code (or recovery code)</label>
              <input id="t" className={`${field} font-mono tracking-widest`} inputMode="numeric" autoComplete="one-time-code" value={totp} onChange={(e) => setTotp(e.target.value)} required autoFocus />
            </div>
          )}
          {error && <p role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300">{error}{adminUrl && <a className="mt-1.5 block font-semibold underline" href={adminUrl}>Open the administrator panel</a>}</p>}
          <button className="w-full rounded-lg bg-sky-700 px-4 py-3 text-base font-semibold text-white transition-colors hover:bg-sky-600 focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-sky-600/30 disabled:opacity-60" disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
          <p className="text-sm text-slate-500 dark:text-slate-400">Forgot your password? Ask your server administrator to set a new one.</p>
          <p className="border-t border-slate-200 pt-4 text-sm text-slate-500 dark:border-slate-700 dark:text-slate-400 lg:hidden">{credit}</p>
        </form>
      </main>
    </div>
  );
}
