import { FormEvent, useEffect, useState } from "react";
import { api, Pkg, User } from "../api";
import { resellers } from "../resellerApi";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

// Every limit offered by the form. 0 means unlimited.
const limits = [
  ["disk_mb", "Disk (MB)"], ["bandwidth_mb", "Monthly bandwidth (MB)"], ["memory_mb", "Memory (MB)"], ["cpu_percent", "CPU % (100 = 1 core)"],
  ["max_domains", "Domains"], ["max_subdomains", "Subdomains"], ["max_aliases", "Domain pointers"],
  ["max_databases", "Databases"], ["max_ftp", "FTP accounts"], ["max_cron", "Cron jobs"], ["max_apps", "Node.js apps"],
] as const;
type Key = (typeof limits)[number][0];

const blank: { name: string } & Record<Key, number> = {
  name: "", disk_mb: 1024, bandwidth_mb: 10240, memory_mb: 1024, cpu_percent: 100, max_domains: 5, max_subdomains: 10, max_aliases: 5, max_databases: 5, max_ftp: 5, max_cron: 5, max_apps: 2,
};

export default function Packages({ me }: { me: User }) {
  // a reseller package may forbid own plans: the page then only lists the plans to hand out
  const [canEdit, setCanEdit] = useState(me.role === "admin");
  useEffect(() => { if (me.role === "reseller") resellers.overview(me.id).then((r) => setCanEdit(r.limits.can_manage_packages)).catch(() => undefined); }, [me.id, me.role]);
  const [pkgs, setPkgs] = useState<Pkg[]>([]);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [f, setF] = useState(blank);
  const [editing, setEditing] = useState<Pkg | null>(null);
  const load = () => api.packages().then((r) => setPkgs(r.packages)).catch((e) => setError(errMsg(e)));
  useEffect(() => { load(); }, []);

  const reset = () => { setEditing(null); setF(blank); };

  function edit(p: Pkg) {
    setError(""); setNote(""); setEditing(p);
    const next = { ...blank, name: p.name };
    for (const [k] of limits) next[k] = p[k];
    setF(next);
    window.scrollTo(0, 0);
  }

  async function save(e: FormEvent) {
    e.preventDefault(); setError(""); setNote("");
    try {
      // an update sends the whole package so settings without a field here are preserved
      if (editing) { await api.updatePackage(editing.id, { ...editing, ...f }); setNote(`Saved ${f.name}. New domain, database and FTP limits apply immediately.`); }
      else { await api.createPackage(f); setNote(`Created ${f.name}.`); }
      reset(); load();
    } catch (err) { setError(errMsg(err)); }
  }

  async function del(p: Pkg) {
    if (!window.confirm(`Delete package ${p.name}?`)) return;
    try { await api.deletePackage(p.id); if (editing?.id === p.id) reset(); load(); } catch (err) { setError(errMsg(err)); }
  }

  return (
    <div className="space-y-6">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      {!canEdit && me.role === "reseller" && <p className="card text-sm">These are the packages you can put your customers on. Your reseller package does not include creating your own.</p>}
      {canEdit && <form onSubmit={save} className="card grid gap-3 sm:grid-cols-2 lg:grid-cols-5" aria-label={editing ? "Edit package" : "Create package"}>
        <h2 className="text-lg font-semibold sm:col-span-2 lg:col-span-5">{editing ? `Edit package ${editing.name}` : "Add a package"} <span className="text-sm font-normal text-slate-500">(0 = unlimited)</span></h2>
        <div className="lg:col-span-2"><label className="label" htmlFor="pn">Name</label><input id="pn" className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required /></div>
        {limits.map(([k, label]) => (
          <div key={k}><label className="label" htmlFor={k}>{label}</label>
            <input id={k} className="input" type="number" min={0} value={f[k]} onChange={(e) => setF({ ...f, [k]: Number(e.target.value) })} /></div>
        ))}
        <div className="flex items-end gap-2"><button className="btn">{editing ? "Save changes" : "Add package"}</button>
          {editing && <button type="button" className="btn-ghost" onClick={reset}>Cancel</button>}</div>
      </form>}
      <div className="card overflow-x-auto p-0">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="p-3">Name</th><th className="p-3">Disk</th><th className="p-3">Bandwidth</th><th className="p-3">Memory</th><th className="p-3">CPU</th><th className="p-3">Domains</th><th className="p-3">Databases</th><th className="p-3" /></tr></thead>
          <tbody>
            {pkgs.map((p) => (
              <tr key={p.id} className="border-t border-slate-200 dark:border-slate-700">
                <td className="p-3 font-medium">{p.name}</td><td className="p-3">{p.disk_mb || "∞"} MB</td><td className="p-3">{p.bandwidth_mb || "∞"} MB</td><td className="p-3">{p.memory_mb || "∞"} MB</td><td className="p-3">{p.cpu_percent || "∞"}%</td>
                <td className="p-3">{p.max_domains || "∞"}</td><td className="p-3">{p.max_databases || "∞"}</td>
                <td className="whitespace-nowrap p-3 text-right space-x-1">{canEdit && <><button className="btn-ghost" onClick={() => edit(p)}>Edit</button><button className="btn-danger" onClick={() => del(p)}>Delete</button></>}</td>
              </tr>
            ))}
            {pkgs.length === 0 && <tr><td className="p-3 text-slate-500" colSpan={8}>No packages yet. Create one before adding hosting accounts.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
