import { FormEvent, useCallback, useEffect, useState } from "react";
import { fmtBytes, User } from "../api";
import { api4, DBList, DBUserRow } from "../api4";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";
import CreateDatabase from "../components/CreateDatabase";
import DbUserCard from "../components/DbUserCard";
import { Block, G, HeadButton, outline, outlineDanger, PageHead, panel } from "../components/DbUi";
import ManageDatabase, { grantsWith } from "../components/ManageDatabase";
import { openPhpMyAdmin } from "../pma";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
type View = { name: "list" } | { name: "users" } | { name: "database"; id: number };

export default function Databases({ me }: { me: User }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [d, setD] = useState<DBList | null>(null);
  const [view, setView] = useState<View>({ name: "list" });
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [u, setU] = useState({ name: "", password: "" });
  const [cidr, setCidr] = useState("");
  const ready = !manager || accountId !== undefined;

  const load = useCallback(() => {
    if (!ready) return;
    api4.dbs(accountId).then(setD).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);
  useEffect(load, [load]);
  useEffect(() => setView({ name: "list" }), [accountId]);

  const run = useCallback(async (fn: () => Promise<unknown>, ok?: string) => {
    setError(""); setNote("");
    try { await fn(); if (ok) setNote(ok); load(); } catch (e) { setError(errMsg(e)); }
  }, [load]);

  const show = (v: View) => { setError(""); setNote(""); setView(v); window.scrollTo(0, 0); };
  async function phpMyAdmin() {
    setError("");
    try { await openPhpMyAdmin(accountId); } catch (e) { setError(errMsg(e)); }
  }

  const current = view.name === "database" ? d?.databases.find((x) => x.id === view.id) : undefined;
  const usersOf = (id: number) => d?.users.filter((x) => x.grants.some((g) => g.database_id === id && g.privileges.length)).length ?? 0;
  const totalSize = d?.databases.reduce((sum, x) => sum + x.size_bytes, 0) ?? 0;
  const noDatabase = !d || d.databases.length === 0;
  const title = current ? "Manage Database" : view.name === "users" ? "Database Users" : "Databases";

  const toggleGrant = (user: DBUserRow, databaseId: number, priv: string) => {
    const s = new Set(user.grants.find((g) => g.database_id === databaseId)?.privileges ?? []);
    if (priv === "ALL") { if (s.has("ALL")) s.clear(); else { s.clear(); s.add("ALL"); } }
    else { s.delete("ALL"); if (s.has(priv)) s.delete(priv); else s.add(priv); }
    run(() => api4.dbGrants(user.id, grantsWith(user, databaseId, [...s])));
  };

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      <PageHead title={title}>
        {(current || view.name === "users") && <HeadButton icon="database" onClick={() => show({ name: "list" })}>Manage Databases</HeadButton>}
        {view.name !== "users" && <HeadButton icon="user" onClick={() => show({ name: "users" })}>Manage Users</HeadButton>}
        <HeadButton icon="gear" onClick={phpMyAdmin} disabled={noDatabase} title={noDatabase ? "Create a database first" : undefined}>phpMyAdmin</HeadButton>
      </PageHead>
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="whitespace-pre-wrap text-sm text-green-700 dark:text-green-400">{note}</p>}

      {d && current && <ManageDatabase key={current.id} db={current} data={d} run={run} onNotice={setNote} onError={setError} />}

      {d && !current && view.name !== "users" && (<div className="space-y-8">
        <Block title="Databases List" text="All databases, with the number of users that can access each one, its size and number of tables.">
          <div className="flex flex-wrap justify-end gap-4 text-sm">
            <span><span className="text-slate-500">Database Count</span> <strong>{d.databases.length} / {d.max_databases || "Unlimited"}</strong></span>
            <span><span className="text-slate-500">Total Size</span> <strong>{fmtBytes(totalSize)}</strong></span>
          </div>
          <div className={panel}>
            <table className="w-full text-sm">
              <thead><tr className="border-b border-slate-200 text-left text-xs text-slate-500 dark:border-slate-700"><th className="p-3">Database Name</th><th className="p-3">Size</th><th className="p-3">Users</th><th className="p-3">Tables</th><th className="p-3 text-right">Actions</th></tr></thead>
              <tbody>
                {d.databases.map((x) => (
                  <tr key={x.id} className="border-b border-slate-200 last:border-0 hover:bg-sky-50 dark:border-slate-700 dark:hover:bg-slate-700">
                    <td className="p-3"><span className="inline-flex items-center gap-3"><G name="database" className="h-5 w-5 text-slate-400" />{x.name}</span></td>
                    <td className="p-3">{fmtBytes(x.size_bytes)}</td>
                    <td className="p-3">{usersOf(x.id)}</td>
                    <td className="p-3">{d.tables?.[x.name] ?? 0}</td>
                    <td className="space-x-1 whitespace-nowrap p-3 text-right">
                      <button className={outline} onClick={() => show({ name: "database", id: x.id })}>Manage</button>
                      <button className={outlineDanger} onClick={() => { if (window.confirm(`Permanently delete ${x.name} and all its data?`)) run(() => api4.dbDelete(x.id), `${x.name} deleted.`); }}>Delete</button>
                    </td>
                  </tr>))}
                {d.databases.length === 0 && <tr><td colSpan={5} className="p-3 text-slate-500">No databases yet.</td></tr>}
              </tbody>
            </table>
          </div>
        </Block>

        <CreateDatabase key={d.prefix} prefix={d.prefix} accountId={accountId} onCreated={load} />

        <Block title="Server Details" text="Information about the database server and how to connect to it.">
          <dl className="divide-y divide-slate-200 text-sm dark:divide-slate-700">
            <div className="grid gap-1 py-3 sm:grid-cols-[14rem_1fr]"><dt>Version</dt><dd>{d.server?.version || "unavailable"}</dd></div>
            <div className="grid gap-1 py-3 sm:grid-cols-[14rem_1fr]"><dt>SQL Mode</dt>
              <dd className="flex flex-wrap gap-2">{d.server?.sql_mode ? d.server.sql_mode.split(",").map((m) => <code key={m} className="rounded bg-slate-200 px-1.5 py-0.5 text-xs dark:bg-slate-700">{m}</code>) : "unavailable"}</dd></div>
            <div className="grid gap-1 py-3 sm:grid-cols-[14rem_1fr]"><dt>Hostname</dt><dd><code>localhost</code>{d.server?.socket && <> (UNIX socket <code>{d.server.socket}</code>)</>}</dd></div>
          </dl>
        </Block>
      </div>)}

      {d && view.name === "users" && (<div className="space-y-8">
        <Block title="Database Users" text="Create users and manage what each one can do.">
          <div className="card space-y-3">
            <form className="flex flex-wrap gap-2" onSubmit={(e: FormEvent) => { e.preventDefault(); run(() => api4.dbUserCreate(u.name, u.password, accountId), `Created ${u.name}.`).then(() => setU({ name: "", password: "" })); }}>
              <div className="flex items-center gap-1"><span className="text-sm text-slate-500">{d.prefix}</span>
                <input aria-label="User name" className="input w-40" value={u.name} onChange={(e) => setU({ ...u, name: e.target.value })} placeholder="app" required /></div>
              <input aria-label="Password" type="password" autoComplete="new-password" minLength={12} className="input w-56" value={u.password} onChange={(e) => setU({ ...u, password: e.target.value })} placeholder="password (12+ chars)" required />
              <button className="btn">Create user</button>
            </form>
            {d.users.map((x) => (
              <DbUserCard key={x.id} user={x} data={d} onNotice={setNote}
                onToggle={(databaseId, privilege) => toggleGrant(x, databaseId, privilege)}
                onDelete={() => { if (window.confirm(`Delete user ${x.name}?`)) run(() => api4.dbUserDelete(x.id)); }} />
            ))}
            {d.users.length === 0 && <p className="text-sm text-slate-500">No database users yet.</p>}
          </div>
        </Block>

        <Block title="Remote Access" text={`Allow your own IPv4 addresses to connect to MariaDB directly. ${d.remote_enabled ? "Remote listening is enabled on this server." : "The administrator has not enabled remote listening, so these entries have no effect yet."}`}>
          <div className="card space-y-3">
            <form className="flex gap-2" onSubmit={(e: FormEvent) => { e.preventDefault(); run(async () => { const r = await api4.remoteAdd(cidr, accountId); setNote(r.warning || "Added."); setCidr(""); }); }}>
              <input aria-label="IPv4 address or CIDR" className="input w-56" value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="203.0.113.0/24" required />
              <button className="btn">Allow</button></form>
            <ul className="text-sm">{d.remote_hosts.map((h) => <li key={h} className="flex items-center gap-2"><span className="font-mono">{h}</span>
              <button className="btn-ghost text-red-600" onClick={() => run(() => api4.remoteDel(h, accountId))}>remove</button></li>)}</ul>
          </div>
        </Block>
      </div>)}
    </div>
  );
}
