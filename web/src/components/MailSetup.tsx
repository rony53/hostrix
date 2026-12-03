import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { api, MailServer } from "../api";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

export const useMailServer = (enabled: boolean, onInstalled: () => void) => useServerInstall(api.mailServer, enabled, onInstalled);
export const useWebmailServer = (enabled: boolean, onInstalled: () => void) => useServerInstall(api.webmailServer, enabled, onInstalled);

// State of something an administrator installs on the server (mail, webmail). Polls while an
// install runs and calls onInstalled once.
function useServerInstall(fetchStatus: () => Promise<MailServer>, enabled: boolean, onInstalled: () => void) {
  const [status, setStatus] = useState<MailServer | null>(null);
  const done = useRef(onInstalled);
  done.current = onInstalled;
  const wasMissing = useRef(false);

  const load = useCallback(() => {
    if (!enabled) return;
    fetchStatus().then((s) => {
      setStatus(s);
      if (!s.installed) wasMissing.current = true;
      else if (wasMissing.current) { wasMissing.current = false; done.current(); }
    }).catch(() => undefined); // not allowed or unreachable: offer nothing
  }, [enabled, fetchStatus]);
  useEffect(load, [load]);

  const working = status?.state === "queued" || status?.state === "installing";
  useEffect(() => {
    if (!working) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [working, load]);

  return { status, working, reload: load };
}

export const mailStateLabel = (s: MailServer) => (s.state === "queued" ? "waiting" : s.state === "installing" ? "installing…" : s.state === "failed" ? "installation failed" : "not installed");

export function MailInstallForm({ status, onStarted, onCancel }: { status: MailServer; onStarted: () => void; onCancel?: () => void }) {
  const [host, setHost] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [sending, setSending] = useState(false);

  async function install(e: FormEvent) {
    e.preventDefault();
    setError(""); setSending(true);
    try { await api.mailInstall(host.trim().toLowerCase(), password); setPassword(""); onStarted(); }
    catch (err) { setError(errMsg(err)); }
    finally { setSending(false); }
  }

  if (!status.supported) return <p className="text-sm text-amber-600 dark:text-amber-400">Installing the mail server from the panel is available on Ubuntu 24.04 only.</p>;
  if (status.state === "queued" || status.state === "installing") return <p role="status" className="text-sm font-medium">Installing the mail server. This can take several minutes; you may leave this page.</p>;

  return (
    <form onSubmit={install} className="space-y-2 text-left">
      {status.state === "failed" && (
        <details className="text-sm text-red-600 dark:text-red-400"><summary>The last attempt failed. Why</summary><pre className="max-h-40 overflow-auto whitespace-pre-wrap text-xs">{status.message}</pre></details>
      )}
      <p className="text-sm text-slate-500">Installs Postfix, Dovecot, Rspamd and Redis; other services may restart briefly. Your provider must allow port 25; set reverse DNS and an A record for the host name, and open ports 25, 465, 587, 993 and 995. The certificate is self-signed, so mail programs warn once.</p>
      <div className="flex flex-wrap gap-2">
        <input className="input !w-64" aria-label="Mail host name" placeholder="mail.yourdomain.com" value={host} onChange={(e) => setHost(e.target.value)} autoFocus required />
        <input type="password" autoComplete="current-password" aria-label="Your password" className="input !w-64" placeholder="Confirm your password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        <button className="btn" disabled={sending}>{sending ? "Starting…" : status.state === "failed" ? "Try again" : "Install"}</button>
        {onCancel && <button type="button" className="btn-ghost" onClick={onCancel}>Cancel</button>}
      </div>
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
    </form>
  );
}

export function WebmailInstallForm({ status, onStarted, onCancel }: { status: MailServer; onStarted: () => void; onCancel?: () => void }) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [sending, setSending] = useState(false);

  async function install(e: FormEvent) {
    e.preventDefault();
    setError(""); setSending(true);
    try { await api.webmailInstall(password); setPassword(""); onStarted(); }
    catch (err) { setError(errMsg(err)); }
    finally { setSending(false); }
  }

  if (!status.supported) return <p className="text-sm text-amber-600 dark:text-amber-400">Installing webmail is available on Ubuntu 24.04 only.</p>;
  if (status.state === "queued" || status.state === "installing") return <p role="status" className="text-sm font-medium">Installing webmail. This can take a few minutes; you may leave this page.</p>;

  return (
    <form onSubmit={install} className="space-y-2 text-left">
      {status.state === "failed" && (
        <details className="text-sm text-red-600 dark:text-red-400"><summary>The last attempt failed. Why</summary><pre className="max-h-40 overflow-auto whitespace-pre-wrap text-xs">{status.message}</pre></details>
      )}
      <p className="text-sm text-slate-500">Installs Roundcube from Ubuntu on port 2095; open that port in your firewall. E-mail keeps working while it installs.</p>
      <div className="flex flex-wrap gap-2">
        <input type="password" autoComplete="current-password" aria-label="Your password" className="input !w-64" placeholder="Confirm your password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus required />
        <button className="btn" disabled={sending}>{sending ? "Starting…" : status.state === "failed" ? "Try again" : "Install"}</button>
        {onCancel && <button type="button" className="btn-ghost" onClick={onCancel}>Cancel</button>}
      </div>
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
    </form>
  );
}
