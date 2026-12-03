// The certificate of the server itself, and getting or renewing it from Let's Encrypt.
import { FormEvent, useEffect, useState } from "react";
import { api4, ServerCertInfo } from "../api4";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

export default function ServerCert() {
  const [info, setInfo] = useState<ServerCertInfo | null>(null);
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);

  const show = (r: ServerCertInfo) => { setInfo(r); setEmail(r.email); };
  const load = () => api4.serverCert().then(show).catch((e) => setError(errMsg(e)));
  useEffect(() => { load(); }, []);

  async function issue(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(""); setDone(false);
    try { show(await api4.issueServerCert(email)); setDone(true); }
    catch (err) { await load(); setError(errMsg(err)); }
    finally { setBusy(false); }
  }

  const c = info?.certificate;
  const names = info ? [info.hostname, info.mail_host].filter((n, i, all) => n && all.indexOf(n) === i) : [];
  const trusted = c && !c.self_signed;
  return (
    <section className="card space-y-3">
      <h2 className="text-lg font-semibold">SSL certificate of this server</h2>
      {!info ? <p className="text-sm text-slate-500">{error || "Loading…"}</p> : (
        <>
          {c ? (
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
              <dt className="text-slate-500">Issued by</dt><dd className={trusted ? "" : "text-amber-600 dark:text-amber-400"}>{trusted ? c.issuer : "this server itself (self-signed: browsers show a warning)"}</dd>
              <dt className="text-slate-500">Names</dt><dd className="break-all">{c.names?.join(", ")}</dd>
              <dt className="text-slate-500">Valid until</dt><dd>{new Date(c.not_after).toLocaleDateString()}</dd>
              <dt className="text-slate-500">Automatic renewal</dt><dd>{info.auto_renew ? "on" : "off (starts after the first Let's Encrypt certificate)"}</dd>
            </dl>
          ) : <p className="text-sm text-amber-600 dark:text-amber-400">The current certificate cannot be read.</p>}
          <p className="text-sm">A new certificate will cover <strong className="break-all">{names.join(" and ")}</strong> and is used by the panel, phpMyAdmin, webmail, FTP{info.mail_host ? " and mail" : ""}. First point {names.length > 1 ? "these names" : "this name"} to this server in public DNS and keep port 80 open.</p>
          <form onSubmit={issue} className="flex flex-wrap items-end gap-2">
            <div><label className="label" htmlFor="le-email">E-mail for Let's Encrypt notices</label>
              <input id="le-email" type="email" className="input !w-72" value={email} required onChange={(e) => setEmail(e.target.value)} /></div>
            <button className="btn" disabled={busy}>{busy ? "Requesting… up to 2 minutes" : trusted ? "Renew now" : "Get Let's Encrypt certificate"}</button>
          </form>
          {error && <p role="alert" className="break-words text-sm text-red-600 dark:text-red-400">{error}</p>}
          {!error && info.error && <p role="alert" className="break-words text-sm text-red-600 dark:text-red-400">Last attempt failed: {info.error}</p>}
          {done && <p role="status" className="text-sm text-green-700 dark:text-green-400">The certificate is installed. Reload the page, using https://{info.hostname}:2087, to see it.</p>}
        </>
      )}
    </section>
  );
}
