import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { api, MailServer } from "../api";
import { apiMail } from "../apiMail";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

// Shown while the mail server was set up by an older version. An administrator updates it once.
export default function MailUpgrade({ admin, onDone }: { admin: boolean; onDone: () => void }) {
  const [status, setStatus] = useState<MailServer | null>(null);
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [sending, setSending] = useState(false);
  const done = useRef(onDone);
  done.current = onDone;

  const load = useCallback(() => {
    if (!admin) return;
    api.mailServer().then((s) => { setStatus(s); if (s.features) done.current(); }).catch(() => undefined);
  }, [admin]);
  useEffect(load, [load]);

  const working = status?.upgrade_state === "queued" || status?.upgrade_state === "installing";
  useEffect(() => {
    if (!working) return;
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, [working, load]);

  async function start(e: FormEvent) {
    e.preventDefault();
    setError(""); setSending(true);
    try { await apiMail.upgrade(password); setPassword(""); load(); }
    catch (err) { setError(errMsg(err)); }
    finally { setSending(false); }
  }

  return (
    <section className="card space-y-2 text-sm">
      <p className="font-medium">The mail server needs a one-time update for forwarders, automatic replies, spam filters and mailing lists.</p>
      {!admin && <p>Ask your administrator to update it on the E-mail page. Mailboxes keep working.</p>}
      {admin && status && !status.features && (working
        ? <p role="status">Updating the mail server. This takes a few minutes; you may leave this page.</p>
        : <form onSubmit={start} className="space-y-2">
            {status.upgrade_state === "failed" && <details className="text-red-600 dark:text-red-400"><summary>The last attempt failed and the settings were put back. Why</summary><pre className="max-h-40 overflow-auto whitespace-pre-wrap text-xs">{status.upgrade_message}</pre></details>}
            <p className="text-slate-500">Adds one package (dovecot-sieve) and a few settings. Mail services restart for a moment; stored mail is not touched.</p>
            {status.supported ? <div className="flex flex-wrap gap-2">
              <input type="password" autoComplete="current-password" aria-label="Your password" className="input !w-64" placeholder="Confirm your password" value={password} onChange={(e) => setPassword(e.target.value)} required />
              <button className="btn" disabled={sending}>{sending ? "Starting…" : "Update mail server"}</button>
            </div> : <p className="text-amber-600 dark:text-amber-400">Updating from the panel is available on Ubuntu 24.04 only.</p>}
            {error && <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>}
          </form>)}
    </section>
  );
}
