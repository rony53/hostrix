import { FormEvent, useEffect, useState } from "react";
import { api, Pkg } from "../api";

export default function Packages() {
  const [pkgs, setPkgs] = useState<Pkg[]>([]);
  const [error, setError] = useState("");
  const [f, setF] = useState({ name: "", disk_mb: 1024, memory_mb: 1024, cpu_percent: 100, max_domains: 1 });
  const load = () => api.packages().then((r) => setPkgs(r.packages)).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  async function create(e: FormEvent) {
    e.preventDefault(); setError("");
    try { await api.createPackage(f); setF({ ...f, name: "" }); load(); } catch (err) { setError(err instanceof Error ? err.message : "failed"); }
  }
  async function del(p: Pkg) {
    if (!window.confirm(`Delete package ${p.name}?`)) return;
    try { await api.deletePackage(p.id); load(); } catch (err) { setError(err instanceof Error ? err.message : "failed"); }
  }
  const num = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: Number(e.target.value) });

  return (
    <div className="space-y-6">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      <form onSubmit={create} className="card grid gap-3 sm:grid-cols-2 lg:grid-cols-5" aria-label="Create package">
        <div><label className="label" htmlFor="pn">Name</label><input id="pn" className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required /></div>
        <div><label className="label" htmlFor="pd">Disk (MB, 0=∞)</label><input id="pd" className="input" type="number" min={0} value={f.disk_mb} onChange={num("disk_mb")} /></div>
        <div><label className="label" htmlFor="pm">Memory (MB)</label><input id="pm" className="input" type="number" min={0} value={f.memory_mb} onChange={num("memory_mb")} /></div>
        <div><label className="label" htmlFor="pc">CPU % (100 = 1 core)</label><input id="pc" className="input" type="number" min={0} value={f.cpu_percent} onChange={num("cpu_percent")} /></div>
        <div className="flex items-end"><button className="btn">Add package</button></div>
      </form>
      <div className="card overflow-x-auto p-0">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="p-3">Name</th><th className="p-3">Disk</th><th className="p-3">Memory</th><th className="p-3">CPU</th><th className="p-3">Isolation</th><th className="p-3" /></tr></thead>
          <tbody>
            {pkgs.map((p) => (
              <tr key={p.id} className="border-t border-slate-200 dark:border-slate-700">
                <td className="p-3 font-medium">{p.name}</td><td className="p-3">{p.disk_mb || "∞"} MB</td><td className="p-3">{p.memory_mb || "∞"} MB</td><td className="p-3">{p.cpu_percent}%</td><td className="p-3">{p.isolation}</td>
                <td className="p-3 text-right"><button className="btn-danger" onClick={() => del(p)}>Delete</button></td>
              </tr>
            ))}
            {pkgs.length === 0 && <tr><td className="p-3 text-slate-500" colSpan={6}>No packages yet. Create one before adding hosting accounts.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
