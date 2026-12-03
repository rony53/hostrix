import { useCallback, useEffect, useState } from "react";
import { User } from "../api";
import { access, Usage as Report } from "../apiAccess";

export function size(bytes: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
  return `${i === 0 ? bytes : bytes.toFixed(1)} ${units[i]}`;
}

function Meter({ used, limitMb }: { used: number; limitMb: number }) {
  const pct = limitMb > 0 ? Math.min(100, (used / (limitMb * 1048576)) * 100) : 0;
  return (
    <div className="min-w-40">
      <div className="text-sm">{size(used)} <span className="text-slate-500">of {limitMb > 0 ? size(limitMb * 1048576) : "unlimited"}</span></div>
      {limitMb > 0 && <div className="mt-1 h-1.5 rounded bg-slate-200 dark:bg-slate-700"><div className={`h-1.5 rounded ${pct >= 90 ? "bg-red-500" : "bg-sky-600"}`} style={{ width: `${pct}%` }} /></div>}
    </div>
  );
}

export default function Usage({ me }: { me: User }) {
  const [month, setMonth] = useState(() => new Date().toISOString().slice(0, 7));
  const [rows, setRows] = useState<Report[]>([]);
  const [detail, setDetail] = useState<Report | null>(null);
  const [busy, setBusy] = useState<number | null>(null);
  const [error, setError] = useState("");

  const fail = (e: unknown) => setError(e instanceof Error ? e.message : "failed");
  const load = useCallback(async () => {
    setError("");
    try {
      setRows((await access.usageList(month)).accounts);
      if (me.role === "user") setDetail((await access.usage(me.id, month)).usage);
    } catch (e) { fail(e); }
  }, [month, me.id, me.role]);
  useEffect(() => { setDetail(null); load(); }, [load]);

  const open = (id: number) => access.usage(id, month).then((r) => setDetail(r.usage)).catch(fail);
  const refresh = async (id: number) => {
    setBusy(id); setError("");
    try { const r = await access.refreshUsage(id, month); await load(); setDetail(r.usage); } catch (e) { fail(e); } finally { setBusy(null); }
  };

  return (
    <div className="space-y-6">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      <div className="max-w-48"><label className="label" htmlFor="um">Month</label><input id="um" className="input" type="month" value={month} onChange={(e) => e.target.value && setMonth(e.target.value)} /></div>
      <div className="card overflow-x-auto p-0">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="p-3">Account</th><th className="p-3">Disk</th><th className="p-3">Bandwidth</th><th className="p-3">Disk measured</th><th className="p-3" /></tr></thead>
          <tbody>
            {rows.length === 0 && <tr><td className="p-3 text-slate-500" colSpan={5}>No hosting accounts.</td></tr>}
            {rows.map((u) => (
              <tr key={u.account_id} className="border-t border-slate-200 dark:border-slate-700">
                <td className="p-3 font-medium">{u.username}</td>
                <td className="p-3"><Meter used={u.disk.total_bytes} limitMb={u.disk.limit_mb} /></td>
                <td className="p-3"><Meter used={u.bandwidth.bytes} limitMb={u.bandwidth.limit_mb} /></td>
                <td className="p-3">{u.disk.measured_at ? new Date(u.disk.measured_at).toLocaleString() : "not yet"}</td>
                <td className="p-3 space-x-1 whitespace-nowrap text-right">
                  {me.role !== "user" && <button className="btn-ghost" onClick={() => open(u.account_id)}>Details</button>}
                  <button className="btn" disabled={busy !== null} onClick={() => refresh(u.account_id)}>{busy === u.account_id ? "Measuring…" : "Measure now"}</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {detail && (
        <section className="card space-y-3" aria-label="Usage details">
          <h2 className="text-lg font-semibold">{detail.username}, {detail.bandwidth.month}</h2>
          <p className="text-sm">Files {size(detail.disk.files_bytes)} (of which e-mail {size(detail.disk.mail_bytes)}), databases {size(detail.disk.databases_bytes)}, {detail.disk.inodes} files and folders.</p>
          {detail.bandwidth.days?.length ? (
            <table className="text-sm"><thead className="text-left text-xs uppercase text-slate-500"><tr><th className="pr-8">Day (UTC)</th><th>Web traffic</th></tr></thead>
              <tbody>{detail.bandwidth.days.map((d) => <tr key={d.day}><td className="pr-8">{d.day}</td><td>{size(d.bytes)}</td></tr>)}</tbody></table>
          ) : <p className="text-sm text-slate-500">No web traffic counted in this month.</p>}
        </section>
      )}
      <p className="text-xs text-slate-500 dark:text-slate-400">Collected every hour. Bandwidth is what the web server sent for your sites; e-mail, FTP and database traffic are not counted.</p>
    </div>
  );
}
