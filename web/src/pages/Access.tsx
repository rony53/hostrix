import { FormEvent, useCallback, useEffect, useState } from "react";
import { User } from "../api";
import { api4, FTPAcc, SSHKey } from "../api4";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

export default function Access({ me }: { me: User }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [ftp, setFtp] = useState<{ accounts: FTPAcc[]; prefix: string; connection: Record<string, string | number> } | null>(null);
  const [ssh, setSsh] = useState<{ keys: SSHKey[]; shell: string; shell_allowed: boolean; connection: Record<string, string | number> } | null>(null);
  const [f, setF] = useState({ name: "", password: "", home_subdir: "domains", quota_mb: 0 });
  const [k, setK] = useState({ label: "", public_key: "" });
  const [priv, setPriv] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const ready = !manager || accountId !== undefined;
  const target = manager ? accountId : me.id;

  const load = useCallback(() => {
    if (!ready) return;
    api4.ftp(accountId).then(setFtp).catch((e) => setError(errMsg(e)));
    api4.ssh(accountId).then(setSsh).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);
  useEffect(load, [load]);
  const run = async (fn: () => Promise<unknown>, ok?: string) => {
    setError(""); setNote("");
    try { await fn(); if (ok) setNote(ok); load(); } catch (e) { setError(errMsg(e)); }
  };

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}

      <section className="card space-y-3">
        <h2 className="text-lg font-semibold">FTP accounts</h2>
        {ftp && <p className="text-sm text-slate-500">Host {String(ftp.connection.host)}, port {ftp.connection.port}, {String(ftp.connection.encryption)}. Passive ports {String(ftp.connection.passive_ports)}.</p>}
        <form className="grid gap-2 sm:grid-cols-5" onSubmit={(e: FormEvent) => { e.preventDefault(); run(() => api4.ftpCreate({ name: f.name, password: f.password, home_subdir: f.home_subdir, quota_mb: f.quota_mb }, accountId), `Created ${ftp?.prefix}${f.name}.`).then(() => setF({ ...f, name: "", password: "" })); }}>
          <div className="flex items-center gap-1"><span className="text-sm text-slate-500">{ftp?.prefix}</span><input aria-label="FTP user" className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="dev" required /></div>
          <input aria-label="FTP password" type="password" autoComplete="new-password" className="input" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} placeholder="password (12+)" required />
          <input aria-label="Directory" className="input" value={f.home_subdir} onChange={(e) => setF({ ...f, home_subdir: e.target.value })} placeholder="domains/example.com/public_html" />
          <input aria-label="Quota MB" type="number" min={0} className="input" value={f.quota_mb} onChange={(e) => setF({ ...f, quota_mb: Number(e.target.value) })} title="0 = unlimited" />
          <button className="btn">Add</button></form>
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th>User</th><th>Directory</th><th>Quota</th><th>Status</th><th /></tr></thead>
          <tbody>{ftp?.accounts.map((a) => (
            <tr key={a.id} className="border-t border-slate-200 dark:border-slate-700"><td className="py-1 font-mono">{a.username}</td><td>{a.home_subdir}</td><td>{a.quota_mb ? `${a.quota_mb} MB` : "unlimited"}</td><td>{a.status}</td>
              <td className="space-x-1 text-right">
                <button className="btn-ghost" onClick={() => { const p = window.prompt("New password (12+ characters)"); if (p) run(() => api4.ftpPatch(a.id, { password: p }), "Password changed."); }}>password</button>
                <button className="btn-ghost" onClick={() => run(() => api4.ftpPatch(a.id, { status: a.status === "active" ? "suspended" : "active" }))}>{a.status === "active" ? "disable" : "enable"}</button>
                <button className="btn-ghost text-red-600" onClick={() => { if (window.confirm(`Delete ${a.username}?`)) run(() => api4.ftpDelete(a.id)); }}>delete</button></td></tr>))}</tbody></table>
      </section>

      <section className="card space-y-3">
        <h2 className="text-lg font-semibold">SSH / SFTP keys</h2>
        {ssh && <p className="text-sm text-slate-500">Connect to {String(ssh.connection.host)} port {ssh.connection.port} as <code>{String(ssh.connection.user)}</code>. Authentication is by public key only; SFTP is chrooted to your home. Shell: <strong>{ssh.shell}</strong>.</p>}
        {ssh && me.role !== "user" && target && (
          <label className="text-sm">Shell access <select className="input ml-2 w-auto" value={ssh.shell} onChange={(e) => run(() => api4.shellSet(target, e.target.value), "Shell mode updated.")}>
            <option value="none">None (SFTP only)</option><option value="jailed">Jailed shell</option></select></label>)}
        <form className="grid gap-2 sm:grid-cols-4" onSubmit={(e: FormEvent) => { e.preventDefault(); run(() => api4.sshAdd(k.label, k.public_key, accountId), "Key added.").then(() => setK({ label: "", public_key: "" })); }}>
          <input aria-label="Label" className="input" value={k.label} onChange={(e) => setK({ ...k, label: e.target.value })} placeholder="laptop" required />
          <input aria-label="Public key" className="input sm:col-span-2" value={k.public_key} onChange={(e) => setK({ ...k, public_key: e.target.value })} placeholder="ssh-ed25519 AAAA…" required />
          <div className="flex gap-2"><button className="btn">Add key</button>
            <button type="button" className="btn-ghost" onClick={() => run(async () => { const r = await api4.sshGenerate(k.label || "generated", accountId); setPriv(r.private_key); })}>Generate</button></div></form>
        {priv && <div className="rounded-md border border-amber-400 p-3 text-sm"><p className="mb-1 font-medium">Save this private key now — it is not stored and cannot be shown again.</p>
          <textarea readOnly className="input h-40 font-mono text-xs" value={priv} onFocus={(e) => e.currentTarget.select()} />
          <button className="btn-ghost mt-1" onClick={() => setPriv("")}>I have saved it</button></div>}
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th>Label</th><th>Fingerprint</th><th /></tr></thead>
          <tbody>{ssh?.keys.map((x) => (
            <tr key={x.id} className="border-t border-slate-200 dark:border-slate-700"><td className="py-1">{x.label}</td><td className="font-mono text-xs">{x.fingerprint}</td>
              <td className="space-x-1 text-right"><button className="btn-ghost" onClick={() => run(() => api4.sshToggle(x.id, !x.authorized))}>{x.authorized ? "revoke" : "authorize"}</button>
                <button className="btn-ghost text-red-600" onClick={() => run(() => api4.sshDelete(x.id))}>delete</button></td></tr>))}</tbody></table>
      </section>
    </div>
  );
}
