// "Manage Database": overview, who can access it, and import/export/maintenance.
import { FormEvent, useCallback, useEffect, useState } from "react";
import { fmtBytes } from "../api";
import { api4, DBDetails, DBList, DBRow, DBUserRow } from "../api4";
import { PasswordDialog } from "./DbUserCard";
import { Block, G, Glyph, outline, outlineDanger, panel } from "./DbUi";
import Modal from "./Modal";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
type Run = (fn: () => Promise<unknown>, ok?: string) => Promise<void>;

// A user's complete grant list with the entry for one database replaced (empty removes access).
export function grantsWith(user: DBUserRow, databaseId: number, privileges: string[]) {
  const rest = user.grants.filter((g) => g.database_id !== databaseId && g.privileges.length)
    .map((g) => ({ database_id: g.database_id, privileges: g.privileges }));
  return privileges.length ? [...rest, { database_id: databaseId, privileges }] : rest;
}

function Cell({ icon, label, value, span }: { icon: Glyph; label: string; value: string; span: string }) {
  return (
    <div className={`flex items-center gap-3 bg-white p-4 dark:bg-slate-800 ${span}`}>
      <G name={icon} className="h-6 w-6 shrink-0" />
      <div className="min-w-0"><div className="text-xs text-slate-500">{label}</div><div className="break-all text-sm">{value}</div></div>
    </div>
  );
}

function Privileges({ user, database, all, onClose, run }: { user: DBUserRow; database: DBRow; all: string[]; onClose: () => void; run: Run }) {
  const current = user.grants.find((g) => g.database_id === database.id)?.privileges ?? [];
  const single = all.filter((p) => p !== "ALL");
  const [chosen, setChosen] = useState(() => new Set(current.includes("ALL") ? single : current));
  const toggle = (p: string) => setChosen((s) => { const n = new Set(s); if (n.has(p)) n.delete(p); else n.add(p); return n; });
  const save = (e: FormEvent) => {
    e.preventDefault();
    const list = chosen.size === single.length ? ["ALL"] : [...chosen];
    run(() => api4.dbGrants(user.id, grantsWith(user, database.id, list)), "Privileges saved.").then(onClose);
  };
  return (
    <Modal title={`Privileges of ${user.name}`} onClose={onClose}>
      <form onSubmit={save} className="space-y-3">
        <p className="text-sm text-slate-500">On database <code>{database.name}</code>. Saving with nothing selected removes access.</p>
        <label className="flex items-center gap-2 text-sm font-medium"><input type="checkbox" checked={chosen.size === single.length} onChange={(e) => setChosen(new Set(e.target.checked ? single : []))} /> Full access</label>
        <div className="grid grid-cols-2 gap-1 text-xs sm:grid-cols-3">
          {single.map((p) => <label key={p} className="flex items-center gap-2"><input type="checkbox" checked={chosen.has(p)} onChange={() => toggle(p)} />{p}</label>)}
        </div>
        <div className="flex justify-end gap-2"><button type="button" className="btn-ghost" onClick={onClose}>Cancel</button><button className="btn">Save privileges</button></div>
      </form>
    </Modal>
  );
}

export default function ManageDatabase({ db, data, run, onNotice, onError }: {
  db: DBRow; data: DBList; run: Run; onNotice: (m: string) => void; onError: (m: string) => void;
}) {
  const [info, setInfo] = useState<DBDetails | null>(null);
  const [add, setAdd] = useState("");
  const [password, setPassword] = useState<DBUserRow | null>(null);
  const [privileges, setPrivileges] = useState<DBUserRow | null>(null);
  const [importing, setImporting] = useState(false);
  const [path, setPath] = useState("");
  const [busy, setBusy] = useState("");

  const load = useCallback(() => { api4.dbDetails(db.id).then((r) => setInfo(r.details)).catch((e) => onError(errMsg(e))); }, [db.id, onError]);
  useEffect(load, [load]);

  const withAccess = data.users.filter((u) => u.grants.some((g) => g.database_id === db.id && g.privileges.length));
  const others = data.users.filter((u) => !withAccess.includes(u));
  const summary = (u: DBUserRow) => {
    const p = u.grants.find((g) => g.database_id === db.id)?.privileges ?? [];
    return p.includes("ALL") ? "Full access" : `${p.length} privilege${p.length === 1 ? "" : "s"}`;
  };
  const operate = async (label: string, fn: () => Promise<string>) => {
    setBusy(label); onError(""); onNotice("");
    try { onNotice(await fn()); load(); } catch (e) { onError(errMsg(e)); } finally { setBusy(""); }
  };
  const exportAs = (format: "sql" | "gz") => operate(`export-${format}`, async () => { const r = await api4.dbExport(db.id, format); return `${r.path} — ${r.note}`; });
  const maintain = (op: string) => operate(op, async () => (await api4.dbOp(db.id, op)).output || `${op} finished`);
  const n = (v: number | undefined) => (info ? String(v ?? 0) : "…");

  const operations: [string, Glyph, string, () => void][] = [
    ["Import", "upload", "import", () => setImporting(true)],
    ["Export as SQL", "archive", "export-sql", () => exportAs("sql")],
    ["Export as GZ", "archive", "export-gz", () => exportAs("gz")],
    ["Check", "search", "check", () => maintain("check")],
    ["Repair", "wrench", "repair", () => maintain("repair")],
    ["Optimize", "rocket", "optimize", () => maintain("optimize")],
  ];

  return (
    <div className="space-y-8">
      <Block title="Overview" text="Detailed information about the database.">
        <div className="grid grid-cols-6 gap-px overflow-hidden rounded border border-slate-200 bg-slate-200 dark:border-slate-700 dark:bg-slate-700">
          <Cell span="col-span-6" icon="database" label="Database Name" value={db.name} />
          <Cell span="col-span-6 sm:col-span-3" icon="text" label="Default Charset" value={info?.charset || "…"} />
          <Cell span="col-span-6 sm:col-span-3" icon="text" label="Default Collation" value={info?.collation || "…"} />
          <Cell span="col-span-6 sm:col-span-3" icon="file" label="Size" value={info ? fmtBytes(info.size) : "…"} />
          <Cell span="col-span-6 sm:col-span-3" icon="user" label="Users" value={String(withAccess.length)} />
          <Cell span="col-span-6 sm:col-span-3" icon="table" label="Tables" value={n(info?.tables)} />
          <Cell span="col-span-6 sm:col-span-3" icon="eye" label="Views" value={n(info?.views)} />
          <Cell span="col-span-6 sm:col-span-2" icon="clock" label="Events" value={n(info?.events)} />
          <Cell span="col-span-6 sm:col-span-2" icon="swap" label="Triggers" value={n(info?.triggers)} />
          <Cell span="col-span-6 sm:col-span-2" icon="code" label="Routines" value={n(info?.routines)} />
        </div>
      </Block>

      <Block title="User Access" text="Users that can access this database, with a summary of their privileges. Other existing users can be granted access with the form below the list.">
        <div className={panel}>
          <table className="w-full text-sm">
            <thead><tr className="border-b border-slate-200 text-left text-xs text-slate-500 dark:border-slate-700"><th className="p-3">User Name</th><th className="p-3">Privileges</th><th className="p-3 text-right">Actions</th></tr></thead>
            <tbody>
              {withAccess.map((u) => (
                <tr key={u.id} className="border-b border-slate-200 dark:border-slate-700">
                  <td className="p-3"><span className="inline-flex items-center gap-3"><G name="user" className="h-5 w-5 text-slate-400" />{u.name}</span></td>
                  <td className="p-3"><span className="rounded bg-sky-100 px-2 py-1 text-xs text-sky-900 dark:bg-sky-900 dark:text-sky-100">{summary(u)}</span></td>
                  <td className="space-x-1 whitespace-nowrap p-3 text-right">
                    <button className={outline} onClick={() => setPassword(u)}>Password</button>
                    <button className={outline} onClick={() => setPrivileges(u)}>Privileges</button>
                    <button className={outlineDanger} onClick={() => { if (window.confirm(`Remove ${u.name}'s access to ${db.name}?`)) run(() => api4.dbGrants(u.id, grantsWith(u, db.id, [])), "Access revoked."); }}>Revoke Access</button>
                  </td>
                </tr>))}
              {withAccess.length === 0 && <tr className="border-b border-slate-200 dark:border-slate-700"><td colSpan={3} className="p-3 text-slate-500">No user can access this database yet.</td></tr>}
            </tbody>
          </table>
          <form className="space-y-2 p-4" onSubmit={(e) => { e.preventDefault(); const u = others.find((x) => String(x.id) === add); if (u) run(() => api4.dbGrants(u.id, grantsWith(u, db.id, ["ALL"])), `${u.name} now has access.`).then(() => setAdd("")); }}>
            <label htmlFor="grant-user" className="block text-sm">Grant access for additional user</label>
            <select id="grant-user" className="input" value={add} onChange={(e) => setAdd(e.target.value)}>
              <option value="">{others.length ? "Select new user…" : "No other users (create one under Manage Users)"}</option>
              {others.map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}
            </select>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-slate-500">The user will be granted all available privileges</span>
              <button className={outline} disabled={!add}><G name="plus" />Grant full access</button>
            </div>
          </form>
        </div>
      </Block>

      <Block title="Database Operations" text="Upload a backup, export, check, repair or optimize the database.">
        <div className="grid gap-2 sm:grid-cols-3">
          {operations.map(([label, icon, key, action]) => (
            <button key={key} className={`${outline} py-2.5`} onClick={action} disabled={busy !== ""}><G name={icon} />{busy === key ? "Working…" : label}</button>
          ))}
        </div>
      </Block>

      {password && <PasswordDialog user={password} onClose={() => setPassword(null)} onSaved={() => onNotice(`Password changed for ${password.name}.`)} />}
      {privileges && <Privileges user={privileges} database={db} all={data.privileges} run={run} onClose={() => setPrivileges(null)} />}
      {importing && (
        <Modal title={`Import into ${db.name}`} onClose={() => setImporting(false)}>
          <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); setImporting(false); operate("import", async () => (await api4.dbImport(db.id, path.trim())).result || "Imported."); }}>
            <p className="text-sm text-slate-500">Upload the .sql or .sql.gz file with the File Manager first. Existing data may be overwritten.</p>
            <label className="label" htmlFor="imp">File path inside your home directory</label>
            <input id="imp" autoFocus className="input" value={path} onChange={(e) => setPath(e.target.value)} placeholder="backups/dump.sql.gz" required />
            <div className="flex justify-end gap-2"><button type="button" className="btn-ghost" onClick={() => setImporting(false)}>Cancel</button><button className="btn">Import</button></div>
          </form>
        </Modal>)}
    </div>
  );
}
