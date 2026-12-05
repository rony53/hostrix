import { FormEvent, useCallback, useEffect, useState } from "react";
import { User } from "../api";
import { api4, MailOverview } from "../api4";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";
import { MailInstallForm, useMailServer, useWebmailServer, WebmailInstallForm } from "../components/MailSetup";
import MailUpgrade from "../components/MailUpgrade";
import { apiMail } from "../apiMail";
import { openWebmail } from "../webmail";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

export default function Mail({ me }: { me: User }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [data, setData] = useState<MailOverview | null>(null);
  const [f, setF] = useState({ domain_id: 0, local_part: "", password: "", quota_mb: 1024 });
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const ready = !manager || accountId !== undefined;

  const load = useCallback(() => {
    if (!ready) return;
    api4.mail(accountId).then(setData).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);
  useEffect(load, [load]);
  const missing = data !== null && !data.available;
  const server = useMailServer(me.role === "admin" && missing, load);
  const [installing, setInstalling] = useState(false); // the form is open
  const webmail = useWebmailServer(me.role === "admin" && data?.available === true, load);
  const [addingWebmail, setAddingWebmail] = useState(false);
  const [outdated, setOutdated] = useState(false);
  const installed = data?.available === true;
  useEffect(() => {
    if (me.role !== "admin" || !installed) return;
    apiMail.features(accountId).then((r) => setOutdated(!r.ready)).catch(() => undefined);
  }, [me.role, installed, accountId]);
  const run = async (fn: () => Promise<unknown>, ok?: string) => {
    setError(""); setNote("");
    try { await fn(); if (ok) setNote(ok); load(); return true; } catch (e) { setError(errMsg(e)); return false; }
  };

  const enabled = data?.domains.filter((d) => d.enabled) ?? [];
  const domainId = enabled.some((d) => d.id === f.domain_id) ? f.domain_id : enabled[0]?.id ?? 0;
  const create = async (e: FormEvent) => {
    e.preventDefault();
    if (await run(() => api4.mailboxCreate({ ...f, domain_id: domainId }), "Mailbox created.")) setF({ ...f, local_part: "", password: "" });
  };

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      {missing && (
        <section className="card space-y-3 text-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p>No mail server is installed on this system.{me.role !== "admin" && " Ask your administrator to add it."}</p>
            {server.status && !installing && !server.working && <button className="btn" onClick={() => setInstalling(true)}>Install mail server</button>}
          </div>
          {server.status && (installing || server.working || server.status.state === "failed") && (
            <MailInstallForm status={server.status} onStarted={() => { setInstalling(false); server.reload(); }} onCancel={installing ? () => setInstalling(false) : undefined} />
          )}
        </section>
      )}

      {data?.available && <>
        {outdated && <MailUpgrade admin onDone={() => setOutdated(false)} />}
        <section className="card space-y-3">
          <h2 className="text-lg font-semibold">Mailboxes</h2>
          <p className="text-sm text-slate-500">Sign in with the full address. Incoming: {String(data.connection.host)}, IMAP {data.connection.imap_port} or POP3 {data.connection.pop3_port} (SSL/TLS). Outgoing: SMTP {data.connection.smtp_port} (STARTTLS) or {data.connection.smtps_port} (SSL/TLS). The certificate is self-signed, so mail programs warn once.</p>
          {data.webmail.available && <p className="text-sm text-slate-500">Webmail: <a className="underline" href={data.webmail.url} target="_blank" rel="noreferrer">{data.webmail.url}</a> (sign in with the full address and the mailbox password). The first time, the browser may warn about the certificate; accept it{data.webmail.one_click && " and click Open webmail again"}.</p>}
          {webmail.status && !webmail.status.installed && (
            <div className="space-y-2 text-sm">
              <div className="flex flex-wrap items-center gap-2"><span>{data.webmail.available ? "Webmail setup did not finish." : "Webmail is not installed."}</span>
                {!addingWebmail && !webmail.working && webmail.status.state !== "failed" && <button className="btn" onClick={() => setAddingWebmail(true)}>Install webmail</button>}</div>
              {(addingWebmail || webmail.working || webmail.status.state === "failed") && (
                <WebmailInstallForm status={webmail.status} onStarted={() => { setAddingWebmail(false); webmail.reload(); }} onCancel={addingWebmail ? () => setAddingWebmail(false) : undefined} />
              )}
            </div>)}
          {enabled.length === 0 ? <p className="text-sm">Turn on e-mail for a domain below first.</p> : (
            <form className="grid gap-2 sm:grid-cols-5" onSubmit={create}>
              <input aria-label="Mailbox name" className="input" value={f.local_part} onChange={(e) => setF({ ...f, local_part: e.target.value })} placeholder="info" required />
              <select aria-label="Domain" className="input" value={domainId} onChange={(e) => setF({ ...f, domain_id: Number(e.target.value) })}>
                {enabled.map((d) => <option key={d.id} value={d.id}>@{d.name}</option>)}</select>
              <input aria-label="Mailbox password" type="password" autoComplete="new-password" className="input" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} placeholder="password (12+)" required />
              <input aria-label="Size limit in MB" type="number" min={0} className="input" value={f.quota_mb} onChange={(e) => setF({ ...f, quota_mb: Number(e.target.value) })} title="MB, 0 = no limit" />
              <button className="btn">Create</button></form>)}
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th>Address</th><th>Size limit</th><th>Status</th><th /></tr></thead>
            <tbody>{data.mailboxes.map((b) => (
              <tr key={b.id} className="border-t border-slate-200 dark:border-slate-700"><td className="py-1 font-mono">{b.address}</td><td>{b.quota_mb ? `${b.quota_mb} MB` : "no limit"}</td><td>{b.status}</td>
                <td className="space-x-1 text-right">
                  {data.webmail.one_click && b.status === "active" && <button className="btn-ghost" onClick={() => run(() => openWebmail(b.id))}>Open webmail</button>}
                  <button className="btn-ghost" onClick={() => { const p = window.prompt("New password (12+ characters)"); if (p) run(() => api4.mailboxPatch(b.id, { password: p }), "Password changed."); }}>password</button>
                  <button className="btn-ghost" onClick={() => { const v = window.prompt("Size limit in MB (0 = no limit)", String(b.quota_mb)); if (v !== null && v.trim() !== "") run(() => api4.mailboxPatch(b.id, { quota_mb: Number(v) }), "Size limit changed."); }}>size</button>
                  <button className="btn-ghost" onClick={() => run(() => api4.mailboxPatch(b.id, { status: b.status === "active" ? "suspended" : "active" }))}>{b.status === "active" ? "disable" : "enable"}</button>
                  <button className="btn-ghost text-red-600" onClick={() => { if (window.confirm(`Delete ${b.address} and all its stored mail? This cannot be undone.`)) run(() => api4.mailboxDelete(b.id)); }}>delete</button></td></tr>))}</tbody></table>
        </section>

        <section className="card space-y-3">
          <h2 className="text-lg font-semibold">E-mail domains</h2>
          {data.domains.length === 0 && <p className="text-sm">Add a domain first.</p>}
          {data.domains.map((d) => (
            <div key={d.id} className="border-t border-slate-200 pt-2 dark:border-slate-700">
              <div className="flex items-center gap-2 text-sm"><span className="font-mono">{d.name}</span><span className="text-slate-500">{d.enabled ? "e-mail on" : "e-mail off"}</span>
                {d.enabled
                  ? <button className="btn-ghost ml-auto" onClick={() => { if (window.confirm(`Turn off e-mail for ${d.name}?`)) run(() => api4.mailDomainOff(d.id), "E-mail turned off."); }}>turn off</button>
                  : <button className="btn ml-auto" onClick={() => run(async () => { const r = await api4.mailDomainOn(d.id); if (r.warnings.length) throw new Error(r.warnings.join(" ")); }, "E-mail turned on.")}>Turn on</button>}
              </div>
              {d.enabled && d.records && (
                <details className="mt-1 text-sm"><summary className="cursor-pointer text-slate-500">DNS records {d.dns_hosted_here ? "(published here; records you already had were kept)" : "(add these where this domain's DNS is hosted)"}</summary>
                  <table className="mt-1 w-full text-xs"><tbody>{d.records.map((r) => (
                    <tr key={r.name + r.type}><td className="pr-3 font-mono">{r.name}</td><td className="pr-3">{r.type}</td><td className="break-all font-mono">{r.content}</td></tr>))}</tbody></table></details>)}
            </div>))}
        </section>
      </>}
    </div>
  );
}
