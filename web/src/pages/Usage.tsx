import { useCallback, useEffect, useState } from "react";
import { api, Stats, User } from "../api";
import { access, LiveUsage, Usage as Report } from "../apiAccess";
import { Bar, Gauge } from "../components/Gauge";

export function size(bytes: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
  return `${i === 0 ? bytes : bytes.toFixed(1)} ${units[i]}`;
}

const LIVE_EVERY = 3000;
const mib = 1048576;
const cores = (pct: number) => `${(pct / 100).toFixed(pct % 100 ? 1 : 0)} ${pct === 100 ? "core" : "cores"}`;

function Meter({ label, used, limit, text, of }: { label: string; used: number; limit: number; text: string; of: string }) {
  return (
    <div className="min-w-36">
      <div className="whitespace-nowrap text-sm tabular-nums">{text} <span className="text-slate-500">{of}</span></div>
      {limit > 0 && <Bar label={label} value={used} max={limit} />}
    </div>
  );
}

const ofSize = (mb: number) => (mb > 0 ? `of ${size(mb * mib)}` : "no limit");
const ofCpu = (pct: number) => (pct > 0 ? `of ${cores(pct)}` : "no limit");

// CPU, memory and (for the administrator) the whole server, asked again every few seconds while
// the page is visible.
function useLive(admin: boolean) {
  const [live, setLive] = useState<{ at: string; accounts: Map<number, LiveUsage>; server: Stats | null } | null>(null);
  const [stale, setStale] = useState(false);
  useEffect(() => {
    let alive = true;
    const tick = () => {
      if (document.hidden) return;
      Promise.all([access.usageLive(), admin ? api.stats() : Promise.resolve(null)])
        .then(([r, server]) => { if (alive) { setLive({ at: r.sampled_at, accounts: new Map(r.accounts.map((a) => [a.account_id, a])), server }); setStale(false); } })
        .catch(() => alive && setStale(true));
    };
    tick();
    const t = setInterval(tick, LIVE_EVERY);
    return () => { alive = false; clearInterval(t); };
  }, [admin]);
  return { live, stale };
}

export default function Usage({ me }: { me: User }) {
  const [month, setMonth] = useState(() => new Date().toISOString().slice(0, 7));
  const [rows, setRows] = useState<Report[]>([]);
  const [detail, setDetail] = useState<Report | null>(null);
  const [busy, setBusy] = useState<number | null>(null);
  const [error, setError] = useState("");
  const { live, stale } = useLive(me.role === "admin");
  const own = me.role === "user" ? live?.accounts.get(me.id) : undefined;
  const ownReport = me.role === "user" ? rows.find((r) => r.account_id === me.id) : undefined;
  const server = live?.server;
  const others = me.role !== "user"; // a customer already has their own figures in the cards above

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
      <section className="space-y-3" aria-label="Live resource usage">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-lg font-semibold">{me.role === "admin" ? "Server right now" : "Right now"}</h2>
          <p className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400" role="status">
            <span aria-hidden="true" className={`h-2 w-2 rounded-full ${stale || !live ? "bg-slate-400" : "animate-pulse bg-emerald-500 motion-reduce:animate-none"}`} />
            {stale ? "Live figures are not available at the moment" : live ? "Live, updated every few seconds" : "Loading…"}
          </p>
        </div>
        {server && (
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Gauge label="CPU" text={`${server.cpu_percent.toFixed(1)}%`} of={`${server.num_cpu} cores, load ${server.load[0].toFixed(2)}`} value={server.cpu_percent} max={100} />
            <Gauge label="Memory" text={size(server.mem_used)} of={`of ${size(server.mem_total)}`} value={server.mem_used} max={server.mem_total} />
            <Gauge label="Swap" text={size(server.swap_used)} of={server.swap_total ? `of ${size(server.swap_total)}` : "no swap set up"} value={server.swap_used} max={server.swap_total} />
            <Gauge label="Disk" text={size(server.disk_used)} of={`of ${size(server.disk_total)}`} value={server.disk_used} max={server.disk_total} />
          </div>
        )}
        {own && (
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Gauge label="CPU" text={cores(own.cpu_percent)} of={ofCpu(own.cpu_limit_percent)} value={own.cpu_percent} max={own.cpu_limit_percent} />
            <Gauge label="Memory" text={size(own.memory_bytes)} of={ofSize(own.memory_limit_mb)} value={own.memory_bytes} max={own.memory_limit_mb * mib} />
            <Gauge label="Disk" text={ownReport ? size(ownReport.disk.total_bytes) : "…"} of={ownReport ? ofSize(ownReport.disk.limit_mb) : ""} value={ownReport?.disk.total_bytes ?? 0} max={(ownReport?.disk.limit_mb ?? 0) * mib} />
            <Gauge label="Bandwidth" text={ownReport ? size(ownReport.bandwidth.bytes) : "…"} of={ownReport ? `${ofSize(ownReport.bandwidth.limit_mb)} in ${month}` : ""} value={ownReport?.bandwidth.bytes ?? 0} max={(ownReport?.bandwidth.limit_mb ?? 0) * mib} />
          </div>
        )}
        {own && <p className="text-xs text-slate-500 dark:text-slate-400">{own.processes} {own.processes === 1 ? "process" : "processes"} running{own.process_limit > 0 ? ` (limit ${own.process_limit})` : ""}.</p>}
      </section>
      <div className="max-w-48"><label className="label" htmlFor="um">Month</label><input id="um" className="input" type="month" value={month} onChange={(e) => e.target.value && setMonth(e.target.value)} /></div>
      <div className="card overflow-x-auto p-0">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="p-3">Account</th>{others && <><th className="p-3">CPU now</th><th className="p-3">Memory now</th></>}<th className="p-3">Disk</th><th className="p-3">Bandwidth</th><th className="p-3">Disk measured</th><th className="p-3" /></tr></thead>
          <tbody>
            {rows.length === 0 && <tr><td className="p-3 text-slate-500" colSpan={others ? 7 : 5}>No hosting accounts.</td></tr>}
            {rows.map((u) => {
              const now = live?.accounts.get(u.account_id);
              return (
              <tr key={u.account_id} className="border-t border-slate-200 dark:border-slate-700">
                <td className="p-3 font-medium">{u.username}</td>
                {others && <><td className="p-3">{now ? <Meter label={`CPU of ${u.username}`} used={now.cpu_percent} limit={now.cpu_limit_percent} text={cores(now.cpu_percent)} of={ofCpu(now.cpu_limit_percent)} /> : "…"}</td>
                <td className="p-3">{now ? <Meter label={`Memory of ${u.username}`} used={now.memory_bytes} limit={now.memory_limit_mb * mib} text={size(now.memory_bytes)} of={ofSize(now.memory_limit_mb)} /> : "…"}</td></>}
                <td className="p-3"><Meter label={`Disk of ${u.username}`} used={u.disk.total_bytes} limit={u.disk.limit_mb * mib} text={size(u.disk.total_bytes)} of={ofSize(u.disk.limit_mb)} /></td>
                <td className="p-3"><Meter label={`Bandwidth of ${u.username}`} used={u.bandwidth.bytes} limit={u.bandwidth.limit_mb * mib} text={size(u.bandwidth.bytes)} of={ofSize(u.bandwidth.limit_mb)} /></td>
                <td className="p-3">{u.disk.measured_at ? new Date(u.disk.measured_at).toLocaleString() : "not yet"}</td>
                <td className="p-3 space-x-1 whitespace-nowrap text-right">
                  {me.role !== "user" && <button className="btn-ghost" onClick={() => open(u.account_id)}>Details</button>}
                  <button className="btn" disabled={busy !== null} onClick={() => refresh(u.account_id)}>{busy === u.account_id ? "Measuring…" : "Measure now"}</button>
                </td>
              </tr>
              );
            })}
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
      <p className="text-xs text-slate-500 dark:text-slate-400">CPU and memory are what the account's processes use at this moment, counting only memory that is not shared. The package limits on them cover apps, cron jobs and SSH; PHP runs under the shared PHP service. Disk and bandwidth are collected every hour. Bandwidth is what the web server sent for your sites; e-mail, FTP and database traffic are not counted.</p>
    </div>
  );
}
