import { FormEvent, useCallback, useEffect, useState } from "react";
import { fmtBytes, User } from "../api";
import { api4, Backup, BackupSchedule } from "../api4";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";
import { Block, outline, outlineDanger, PageHead, panel } from "../components/DbUi";
import Modal from "../components/Modal";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
type Scope = { files: boolean; databases: string[] };
const scopeOf = (b: Backup): Scope => { try { return JSON.parse(b.scope) as Scope; } catch { return { files: false, databases: [] }; } };

function Include({ files, databases, onChange }: { files: boolean; databases: boolean; onChange: (files: boolean, databases: boolean) => void }) {
  return (
    <div className="flex flex-wrap gap-4 text-sm">
      <label className="flex items-center gap-2"><input type="checkbox" checked={files} onChange={(e) => onChange(e.target.checked, databases)} /> Website files</label>
      <label className="flex items-center gap-2"><input type="checkbox" checked={databases} onChange={(e) => onChange(files, e.target.checked)} /> Databases</label>
    </div>
  );
}

function Restore({ backup, onClose, onRestore }: { backup: Backup; onClose: () => void; onRestore: (files: boolean, databases: boolean) => void }) {
  const s = scopeOf(backup);
  const [files, setFiles] = useState(s.files);
  const [databases, setDatabases] = useState(s.databases.length > 0);
  return (
    <Modal title="Restore backup" onClose={onClose}>
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); onRestore(files, databases); }}>
        <p className="text-sm text-slate-500">Made {new Date(backup.started_at).toLocaleString()}. Files with the same name are overwritten, and database contents are replaced by the saved ones. Newer files are kept.</p>
        <Include files={files} databases={databases} onChange={(f, d) => { setFiles(f && s.files); setDatabases(d && s.databases.length > 0); }} />
        {s.databases.length > 0 && <p className="text-xs text-slate-500">Databases: {s.databases.join(", ")}</p>}
        <div className="flex justify-end gap-2"><button type="button" className="btn-ghost" onClick={onClose}>Cancel</button><button className="btn-danger" disabled={!files && !databases}>Restore now</button></div>
      </form>
    </Modal>
  );
}

export default function Backups({ me }: { me: User }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [list, setList] = useState<Backup[]>([]);
  const [schedule, setSchedule] = useState<BackupSchedule | null>(null);
  const [files, setFiles] = useState(true);
  const [databases, setDatabases] = useState(true);
  const [restoring, setRestoring] = useState<Backup | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const ready = !manager || accountId !== undefined;
  const query = accountId !== undefined ? `&account_id=${accountId}` : "";

  const load = useCallback(() => {
    if (!ready) return;
    api4.backups(accountId).then((r) => { setList(r.backups); setSchedule(r.schedule); }).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);
  useEffect(load, [load]);

  const run = async (label: string, fn: () => Promise<string>) => {
    setBusy(label); setError(""); setNote("");
    try { setNote(await fn()); } catch (e) { setError(errMsg(e)); } finally { setBusy(""); load(); }
  };
  const create = (e: FormEvent) => { e.preventDefault(); run("Creating the backup…", async () => { await api4.backupCreate(files, databases, accountId); return "Backup created."; }); };
  const download = (b: Backup, name: string) => `/api/v1/files/download?path=${encodeURIComponent(`${b.dir}/${name}`)}${query}`;

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      <PageHead title="Backups" />
      {busy && <p role="status" className="text-sm font-medium">{busy} Keep this page open.</p>}
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}

      <Block title="Create Backup" text="Backups are stored in your home folder under backups/sets and count towards your disk space. Download important ones to your own computer.">
        <form onSubmit={create} className="card flex flex-wrap items-center justify-between gap-3">
          <Include files={files} databases={databases} onChange={(f, d) => { setFiles(f); setDatabases(d); }} />
          <button className="btn" disabled={busy !== "" || !ready || (!files && !databases)}>Create backup now</button>
        </form>
      </Block>

      <Block title="Your Backups" text="Newest first.">
        <div className={panel}>
          <table className="w-full text-sm">
            <thead><tr className="border-b border-slate-200 text-left text-xs text-slate-500 dark:border-slate-700"><th className="p-3">Date</th><th className="p-3">Type</th><th className="p-3">Contains</th><th className="p-3">Size</th><th className="p-3">Status</th><th className="p-3 text-right">Actions</th></tr></thead>
            <tbody>
              {list.map((b) => {
                const s = scopeOf(b);
                const names = [...(s.files ? ["files.tar.gz"] : []), ...s.databases.map((d) => `db-${d}.sql.gz`)];
                return (
                  <tr key={b.id} className="border-b border-slate-200 align-top last:border-0 dark:border-slate-700">
                    <td className="p-3">{new Date(b.started_at).toLocaleString()}</td>
                    <td className="p-3">{b.kind}</td>
                    <td className="p-3">{[s.files && "files", s.databases.length && `${s.databases.length} database(s)`].filter(Boolean).join(", ")}
                      {open === b.id && <ul className="mt-1">{names.map((n) => <li key={n}><a className="text-sky-700 underline dark:text-sky-300" href={download(b, n)} download>{n}</a></li>)}</ul>}</td>
                    <td className="p-3">{b.status === "succeeded" ? fmtBytes(b.size_bytes) : "—"}</td>
                    <td className="p-3"><span className={b.status === "failed" ? "text-red-600" : ""} title={b.error ?? ""}>{b.status}</span>{b.error && <div className="max-w-xs text-xs text-red-600">{b.error}</div>}</td>
                    <td className="space-x-1 whitespace-nowrap p-3 text-right">
                      {b.status === "succeeded" && <>
                        <button className={outline} onClick={() => setOpen(open === b.id ? null : b.id)} aria-expanded={open === b.id}>Download</button>
                        <button className={outline} disabled={busy !== ""} onClick={() => setRestoring(b)}>Restore</button>
                      </>}
                      <button className={outlineDanger} disabled={busy !== ""} onClick={() => { if (window.confirm("Permanently delete this backup?")) run("Deleting…", async () => { await api4.backupDelete(b.id); return "Backup deleted."; }); }}>Delete</button>
                    </td>
                  </tr>);
              })}
              {list.length === 0 && <tr><td colSpan={6} className="p-3 text-slate-500">No backups yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </Block>

      {schedule && (
        <Block title="Automatic Backups" text="Old automatic backups are removed beyond the number you keep. Backups you create by hand are never removed automatically.">
          <form className="card space-y-3" onSubmit={(e) => { e.preventDefault(); run("Saving…", async () => { await api4.backupSchedule(schedule, accountId); return "Schedule saved."; }); }}>
            <div className="flex flex-wrap gap-3">
              <div><label className="label" htmlFor="bf">How often</label>
                <select id="bf" className="input !w-40" value={schedule.frequency} onChange={(e) => setSchedule({ ...schedule, frequency: e.target.value })}>
                  <option value="off">Off</option><option value="daily">Daily</option><option value="weekly">Weekly</option></select></div>
              <div><label className="label" htmlFor="bk">Keep</label>
                <input id="bk" type="number" min={1} max={30} className="input !w-24" value={schedule.keep} onChange={(e) => setSchedule({ ...schedule, keep: Number(e.target.value) })} /></div>
            </div>
            <Include files={schedule.files} databases={schedule.databases} onChange={(f, d) => setSchedule({ ...schedule, files: f, databases: d })} />
            <button className="btn" disabled={busy !== ""}>Save schedule</button>
          </form>
        </Block>
      )}

      {restoring && <Restore backup={restoring} onClose={() => setRestoring(null)}
        onRestore={(f, d) => { const b = restoring; setRestoring(null); run("Restoring…", async () => { const r = await api4.backupRestore(b.id, f, d); return `Restored: ${(r.restored ?? []).join(", ")}.${r.skipped?.length ? ` Skipped (no longer exist): ${r.skipped.join(", ")}.` : ""}`; }); }} />}
    </div>
  );
}
