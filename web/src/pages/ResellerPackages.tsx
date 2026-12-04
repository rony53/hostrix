import { FormEvent, useEffect, useState } from "react";
import { mb, ResellerPkg, resellers } from "../resellerApi";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

const limits = [["max_accounts", "Hosting accounts"], ["max_disk_mb", "Disk (MB)"], ["max_bandwidth_mb", "Monthly bandwidth (MB)"]] as const;
const switches = [
  ["can_manage_packages", "May create own hosting packages", "Off: hands out your packages that have no shell access."],
  ["can_impersonate", "May sign in as their customers", ""],
  ["allow_overcommit", "Allow overselling disk and bandwidth", "On: the disk and bandwidth limits are not enforced."],
] as const;

const blank = { name: "", max_accounts: 25, max_disk_mb: 51200, max_bandwidth_mb: 512000, allow_overcommit: false, can_manage_packages: true, can_impersonate: true };

export default function ResellerPackages() {
  const [list, setList] = useState<ResellerPkg[]>([]);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [f, setF] = useState(blank);
  const [editing, setEditing] = useState<ResellerPkg | null>(null);
  const load = () => resellers.packages().then((r) => setList(r.reseller_packages)).catch((e) => setError(errMsg(e)));
  useEffect(() => { load(); }, []);

  const reset = () => { setEditing(null); setF(blank); };

  function edit(p: ResellerPkg) {
    setError(""); setNote(""); setEditing(p);
    const { id: _id, resellers: _n, ...rest } = p;
    setF({ ...blank, ...rest });
    window.scrollTo(0, 0);
  }

  async function save(e: FormEvent) {
    e.preventDefault(); setError(""); setNote("");
    const { name, max_accounts, max_disk_mb, max_bandwidth_mb, allow_overcommit, can_manage_packages, can_impersonate } = f;
    const body = { name, max_accounts, max_disk_mb, max_bandwidth_mb, allow_overcommit, can_manage_packages, can_impersonate };
    try {
      if (editing) { await resellers.update(editing.id, body); setNote(`Saved ${name}. It applies to its resellers now.`); }
      else { await resellers.create(body); setNote(`Created ${name}. Assign it when you add a reseller, or from Manage on an existing one.`); }
      reset(); load();
    } catch (err) { setError(errMsg(err)); }
  }

  async function del(p: ResellerPkg) {
    if (!window.confirm(`Delete reseller package ${p.name}?`)) return;
    setError(""); setNote("");
    try { await resellers.remove(p.id); if (editing?.id === p.id) reset(); load(); } catch (err) { setError(errMsg(err)); }
  }

  return (
    <div className="space-y-6">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      <form onSubmit={save} className="card grid gap-3 sm:grid-cols-2 lg:grid-cols-4" aria-label={editing ? "Edit reseller package" : "Create reseller package"}>
        <h2 className="text-lg font-semibold sm:col-span-2 lg:col-span-4">{editing ? `Edit reseller package ${editing.name}` : "Add a reseller package"} <span className="text-sm font-normal text-slate-500">(0 = unlimited)</span></h2>
        <div><label className="label" htmlFor="rpn">Name</label><input id="rpn" className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required /></div>
        {limits.map(([k, label]) => (
          <div key={k}><label className="label" htmlFor={k}>{label}</label>
            <input id={k} className="input" type="number" min={0} value={f[k]} onChange={(e) => setF({ ...f, [k]: Number(e.target.value) })} /></div>
        ))}
        <fieldset className="space-y-2 sm:col-span-2 lg:col-span-4">
          <legend className="label">Permissions</legend>
          {switches.map(([k, label, hint]) => (
            <label key={k} className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-1" checked={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.checked })} />
              <span>{label}{hint && <span className="block text-xs text-slate-500">{hint}</span>}</span>
            </label>
          ))}
        </fieldset>
        <div className="flex gap-2"><button className="btn">{editing ? "Save changes" : "Add reseller package"}</button>
          {editing && <button type="button" className="btn-ghost" onClick={reset}>Cancel</button>}</div>
      </form>
      <div className="card overflow-x-auto p-0">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="p-3">Name</th><th className="p-3">Accounts</th><th className="p-3">Disk</th><th className="p-3">Bandwidth</th><th className="p-3">Own packages</th><th className="p-3">Resellers</th><th className="p-3" /></tr></thead>
          <tbody>
            {list.map((p) => (
              <tr key={p.id} className="border-t border-slate-200 dark:border-slate-700">
                <td className="p-3 font-medium">{p.name}</td><td className="p-3">{p.max_accounts || "Unlimited"}</td>
                <td className="p-3">{mb(p.max_disk_mb)}</td><td className="p-3">{mb(p.max_bandwidth_mb)}</td>
                <td className="p-3">{p.can_manage_packages ? "yes" : "no"}</td><td className="p-3">{p.resellers}</td>
                <td className="whitespace-nowrap p-3 text-right space-x-1"><button className="btn-ghost" onClick={() => edit(p)}>Edit</button>
                  <button className="btn-danger" onClick={() => del(p)} disabled={p.resellers > 0} title={p.resellers > 0 ? "Move its resellers to another package first" : undefined}>Delete</button></td>
              </tr>
            ))}
            {list.length === 0 && <tr><td className="p-3 text-slate-500" colSpan={7}>No reseller packages yet. Without one, a reseller has no limits.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
