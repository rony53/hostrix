import { FormEvent, useState } from "react";
import { api, User } from "../api";

export default function Security({ me, onChanged }: { me: User; onChanged: () => void }) {
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [enroll, setEnroll] = useState<{ secret: string; otpauth_url: string } | null>(null);
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState<string[]>([]);
  const [pw, setPw] = useState({ current: "", next: "", again: "" });
  const [disablePw, setDisablePw] = useState("");

  const run = async (fn: () => Promise<void>) => { setError(""); setNote(""); try { await fn(); } catch (e) { setError(e instanceof Error ? e.message : "failed"); } };

  const startEnroll = () => run(async () => setEnroll(await api.totpEnroll()));
  const verify = (e: FormEvent) => { e.preventDefault(); return run(async () => { const r = await api.totpVerify(code); setRecovery(r.recovery_codes); setEnroll(null); setCode(""); onChanged(); }); };
  const changePw = (e: FormEvent) => { e.preventDefault(); return run(async () => { if (pw.next !== pw.again) throw new Error("The two new passwords do not match."); await api.changePassword(pw.current, pw.next); setNote("Password changed. Reloading to sign in again…"); setTimeout(() => window.location.reload(), 1200); }); };
  const disable = (e: FormEvent) => { e.preventDefault(); return run(async () => { await api.totpDisable(disablePw); setDisablePw(""); setNote("Two-factor authentication disabled."); onChanged(); }); };

  return (
    <div className="max-w-xl space-y-6">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}

      <form onSubmit={changePw} className="card space-y-3" aria-label="Change password">
        <h2 className="text-lg font-semibold">Change password</h2>
        <div><label className="label" htmlFor="cp">Current password</label><input id="cp" className="input" type="password" autoComplete="current-password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} required /></div>
        <div><label className="label" htmlFor="np2">New password (min 12 characters)</label><input id="np2" className="input" type="password" autoComplete="new-password" minLength={12} value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} required /></div>
        <div><label className="label" htmlFor="np3">Repeat the new password</label><input id="np3" className="input" type="password" autoComplete="new-password" minLength={12} value={pw.again} onChange={(e) => setPw({ ...pw, again: e.target.value })} required /></div>
        <p className="text-xs text-slate-500 dark:text-slate-400">This is the password for signing in to the panel. You are signed out everywhere after changing it. FTP and database passwords stay as they are.</p>
        <button className="btn">Change password</button>
      </form>

      <section className="card space-y-3" aria-labelledby="tfa">
        <h2 id="tfa" className="text-lg font-semibold">Two-factor authentication</h2>
        {me.totp_enabled ? (
          <form onSubmit={disable} className="space-y-3">
            <p className="text-sm">Enabled. Enter your password to disable it.</p>
            <input className="input" type="password" autoComplete="current-password" aria-label="Password" value={disablePw} onChange={(e) => setDisablePw(e.target.value)} required />
            <button className="btn-danger">Disable 2FA</button>
          </form>
        ) : enroll ? (
          <form onSubmit={verify} className="space-y-3">
            <p className="text-sm">Add this secret to your authenticator app, then enter the 6-digit code.</p>
            <code className="block break-all rounded bg-slate-100 p-2 text-sm dark:bg-slate-900">{enroll.secret}</code>
            <a className="text-sm text-sky-600 underline dark:text-sky-400" href={enroll.otpauth_url}>Open in authenticator app</a>
            <input className="input" inputMode="numeric" autoComplete="one-time-code" aria-label="Authentication code" value={code} onChange={(e) => setCode(e.target.value)} required />
            <button className="btn">Verify and enable</button>
          </form>
        ) : (
          <button className="btn" onClick={startEnroll}>Set up 2FA</button>
        )}
        {recovery.length > 0 && (
          <div role="status" className="rounded border border-amber-400 bg-amber-50 p-3 text-sm dark:bg-amber-950">
            <p className="mb-2 font-medium">Recovery codes — save them now, they are shown only once:</p>
            <ul className="grid grid-cols-2 gap-1 font-mono">{recovery.map((c) => <li key={c}>{c}</li>)}</ul>
          </div>
        )}
      </section>
    </div>
  );
}
