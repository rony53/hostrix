// One database user: collapsed to its name until "Manage" is opened; the password is changed in a popup.
import { FormEvent, useState } from "react";
import { api4, DBList } from "../api4";
import { generatePassword } from "./CreateDatabase";
import Modal from "./Modal";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
type DbUser = DBList["users"][number];

export function PasswordDialog({ user, onClose, onSaved }: { user: DbUser; onClose: () => void; onSaved: () => void }) {
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function save(e: FormEvent) {
    e.preventDefault(); setError("");
    if (password.length < 12) { setError("The password needs at least 12 characters."); return; }
    setBusy(true);
    try { await api4.dbUserPassword(user.id, password); onSaved(); onClose(); }
    catch (err) { setError(errMsg(err)); setBusy(false); }
  }

  return (
    <Modal title="Change password" onClose={onClose}>
      <form onSubmit={save} className="space-y-3">
        <p className="text-sm text-slate-500">Database user <code>{user.name}</code>. Websites using the old password stop connecting until you update them.</p>
        {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
        <div>
          <label className="label" htmlFor={`pwi-${user.id}`}>New password (at least 12 characters)</label>
          <input id={`pwi-${user.id}`} autoFocus className="input" type={show ? "text" : "password"} autoComplete="new-password" minLength={12} value={password} onChange={(e) => setPassword(e.target.value)} required />
        </div>
        <div className="flex gap-2">
          <button type="button" className="btn-ghost" onClick={() => { setPassword(generatePassword()); setShow(true); }}>Generate</button>
          <button type="button" className="btn-ghost" onClick={() => setShow((s) => !s)} aria-pressed={show}>{show ? "Hide" : "Show"}</button>
        </div>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn" disabled={busy}>{busy ? "Saving…" : "Change password"}</button>
        </div>
      </form>
    </Modal>
  );
}

export default function DbUserCard({ user, data, startOpen, onToggle, onDelete, onNotice }: {
  user: DbUser; data: DBList; startOpen?: boolean;
  onToggle: (databaseId: number, privilege: string) => void; onDelete: () => void; onNotice: (message: string) => void;
}) {
  const [open, setOpen] = useState(!!startOpen);
  const [changing, setChanging] = useState(false);
  const granted = user.grants.filter((g) => g.privileges.length).map((g) => g.database);

  return (
    <div className="rounded-md border border-slate-200 p-3 dark:border-slate-700">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div><span className="font-mono">{user.name}</span>
          <span className="ml-3 text-xs text-slate-500">{granted.length ? `access to ${granted.join(", ")}` : "no database access"}</span></div>
        <button className="btn-ghost" onClick={() => setOpen((o) => !o)} aria-expanded={open}>{open ? "Close" : "Manage"}</button>
      </div>
      {open && (
        <div className="mt-3 space-y-3 border-t border-slate-200 pt-3 dark:border-slate-700">
          {data.databases.length === 0 ? <p className="text-sm text-slate-500">Create a database to grant access.</p> : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs"><thead><tr className="text-left text-slate-500"><th>Database</th>{data.privileges.map((p) => <th key={p} className="px-1">{p}</th>)}</tr></thead>
                <tbody>{data.databases.map((db) => {
                  const g = new Set(user.grants.find((y) => y.database_id === db.id)?.privileges ?? []);
                  return <tr key={db.id}><td className="font-mono">{db.name}</td>
                    {data.privileges.map((p) => <td key={p} className="px-1"><input type="checkbox" aria-label={`${p} on ${db.name}`} checked={g.has(p) || (g.has("ALL") && p !== "ALL")} onChange={() => onToggle(db.id, p)} /></td>)}</tr>;
                })}</tbody></table>
            </div>)}
          <div className="flex gap-2">
            <button className="btn-ghost" onClick={() => setChanging(true)}>Change password</button>
            <button className="btn-ghost text-red-600" onClick={onDelete}>Delete user</button>
          </div>
        </div>)}
      {changing && <PasswordDialog user={user} onClose={() => setChanging(false)} onSaved={() => onNotice(`Password changed for ${user.name}.`)} />}
    </div>
  );
}
