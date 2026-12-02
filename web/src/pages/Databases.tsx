import { FormEvent, useCallback, useEffect, useState } from "react";
import { fmtBytes, User } from "../api";
import { api4, DBList } from "../api4";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

export default function Databases({ me }: { me: User }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [d, setD] = useState<DBList | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [dbName, setDbName] = useState("");
  const [u, setU] = useState({ name: "", password: "" });
  const [cidr, setCidr] = useState("");
  const ready = !manager || accountId !== undefined;

  const load = useCallback(() => {
    if (!ready) return;
    api4.dbs(accountId).then(setD).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);
  useEffect(load, [load]);

  const run = async (fn: () => Promise<unknown>, ok?: string) => {
    setError(""); setNote("");
    try { await fn(); if (ok) setNote(ok); load(); } catch (e) { setError(errMsg(e)); }
  };

  // phpMyAdmin sign-in: the one-time token is POSTed from a form so it never appears in a URL, history or logs.
  async function openPMA() {
    setError("");
    try {
      const r = await api4.sso(accountId);
      const f = document.createElement("form");
      f.method = "POST"; f.action = r.url; f.target = "_blank";
      const i = document.createElement("input"); i.type = "hidden"; i.name = "token"; i.value = r.token;
      f.appendChild(i); document.body.appendChild(f); f.submit(); f.remove();
    } catch (e) { setError(errMsg(e)); }
  }

  const toggleGrant = (user: DBList["users"][number], dbID: number, priv: string) => {
    const cur = new Map(user.grants.map((g) => [g.database_id, new Set(g.privileges)]));
    const s = cur.get(dbID) ?? new Set<string>();
    if (priv === "ALL") { if (s.has("ALL")) s.clear(); else { s.clear(); s.add("ALL"); } }
    else { s.delete("ALL"); if (s.has(priv)) s.delete(priv); else s.add(priv); }
    cur.set(dbID, s);
    const grants = [...cur.entries()].filter(([, v]) => v.size).map(([database_id, v]) => ({ database_id, privileges: [...v] }));
    run(() => api4.dbGrants(user.id, grants));
  };

  const importDump = (id: number) => {
    const p = window.prompt("Path of the .sql or .sql.gz file inside your home directory (e.g. backups/dump.sql.gz). Existing data may be overwritten.");
    if (p) run(async () => { const r = await api4.dbImport(id, p); setNote(r.result || "Imported."); });
  };

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}

      <section className="card space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-lg font-semibold">Databases</h2>
          <button className="btn" onClick={openPMA} disabled={!d || d.databases.length === 0}>Open phpMyAdmin</button>
        </div>
        <form className="flex flex-wrap gap-2" onSubmit={(e: FormEvent) => { e.preventDefault(); run(() => api4.dbCreate(dbName, accountId), `Created ${dbName}.`).then(() => setDbName("")); }}>
          <div className="flex items-center gap-1"><span className="text-sm text-slate-500">{d?.prefix}</span>
            <input aria-label="Database name" className="input w-48" value={dbName} onChange={(e) => setDbName(e.target.value)} placeholder="shop" required /></div>
          <button className="btn">Create database</button>
        </form>
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th>Name</th><th>Size</th><th className="text-right">Actions</th></tr></thead>
          <tbody>{d?.databases.map((x) => (
            <tr key={x.id} className="border-t border-slate-200 dark:border-slate-700">
              <td className="py-1 font-mono">{x.name}</td><td>{fmtBytes(x.size_bytes)}</td>
              <td className="space-x-1 text-right">
                {["check", "optimize", "repair"].map((op) => <button key={op} className="btn-ghost" onClick={() => run(async () => { const r = await api4.dbOp(x.id, op); setNote(r.output || `${op} done`); })}>{op}</button>)}
                <button className="btn-ghost" onClick={() => run(async () => { const r = await api4.dbExport(x.id); setNote(`${r.path} — ${r.note}`); })}>export</button>
                <button className="btn-ghost" onClick={() => importDump(x.id)}>import</button>
                <button className="btn-ghost text-red-600" onClick={() => { if (window.confirm(`Permanently delete ${x.name} and all its data?`)) run(() => api4.dbDelete(x.id)); }}>delete</button>
              </td></tr>))}
          </tbody></table>
        {d && d.databases.length === 0 && <p className="text-sm text-slate-500">No databases yet.</p>}
      </section>

      <section className="card space-y-3">
        <h2 className="text-lg font-semibold">Database users</h2>
        <form className="flex flex-wrap gap-2" onSubmit={(e: FormEvent) => { e.preventDefault(); run(() => api4.dbUserCreate(u.name, u.password, accountId), `Created ${u.name}.`).then(() => setU({ name: "", password: "" })); }}>
          <div className="flex items-center gap-1"><span className="text-sm text-slate-500">{d?.prefix}</span>
            <input aria-label="User name" className="input w-40" value={u.name} onChange={(e) => setU({ ...u, name: e.target.value })} placeholder="app" required /></div>
          <input aria-label="Password" type="password" autoComplete="new-password" className="input w-56" value={u.password} onChange={(e) => setU({ ...u, password: e.target.value })} placeholder="password (12+ chars)" required />
          <button className="btn">Create user</button>
        </form>
        {d?.users.map((x) => (
          <div key={x.id} className="rounded-md border border-slate-200 p-3 dark:border-slate-700">
            <div className="mb-2 flex items-center justify-between"><span className="font-mono">{x.name}</span>
              <span className="space-x-1">
                <button className="btn-ghost" onClick={() => { const p = window.prompt("New password (12+ characters)"); if (p) run(() => api4.dbUserPassword(x.id, p), "Password changed."); }}>password</button>
                <button className="btn-ghost text-red-600" onClick={() => { if (window.confirm(`Delete user ${x.name}?`)) run(() => api4.dbUserDelete(x.id)); }}>delete</button></span></div>
            {d.databases.length === 0 ? <p className="text-sm text-slate-500">Create a database to grant access.</p> : (
              <table className="w-full text-xs"><thead><tr className="text-left text-slate-500"><th>Database</th>{d.privileges.map((p) => <th key={p}>{p}</th>)}</tr></thead>
                <tbody>{d.databases.map((db) => {
                  const g = new Set(x.grants.find((y) => y.database_id === db.id)?.privileges ?? []);
                  return <tr key={db.id}><td className="font-mono">{db.name}</td>
                    {d.privileges.map((p) => <td key={p}><input type="checkbox" aria-label={`${p} on ${db.name}`} checked={g.has(p) || (g.has("ALL") && p !== "ALL")} onChange={() => toggleGrant(x, db.id, p)} /></td>)}</tr>;
                })}</tbody></table>)}
          </div>))}
      </section>

      <section className="card space-y-3">
        <h2 className="text-lg font-semibold">Remote access</h2>
        <p className="text-sm text-slate-500">Allow your own IPv4 addresses to connect to MariaDB directly. {d?.remote_enabled ? "Remote listening is enabled on this server." : "The administrator has not enabled remote listening, so these entries have no effect yet."}</p>
        <form className="flex gap-2" onSubmit={(e: FormEvent) => { e.preventDefault(); run(async () => { const r = await api4.remoteAdd(cidr, accountId); setNote(r.warning || "Added."); setCidr(""); }); }}>
          <input aria-label="IPv4 address or CIDR" className="input w-56" value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="203.0.113.0/24" required />
          <button className="btn">Allow</button></form>
        <ul className="text-sm">{d?.remote_hosts.map((h) => <li key={h} className="flex items-center gap-2"><span className="font-mono">{h}</span>
          <button className="btn-ghost text-red-600" onClick={() => run(() => api4.remoteDel(h, accountId))}>remove</button></li>)}</ul>
      </section>
    </div>
  );
}
