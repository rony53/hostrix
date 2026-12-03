import { useEffect, useState } from "react";
import { api, fmtBytes, fmtUptime, Service, Stats } from "../api";
import { MailInstallForm, mailStateLabel, useMailServer } from "../components/MailSetup";

function Meter({ label, value, max, text }: { label: string; value: number; max: number; text: string }) {
  return (
    <div className="card">
      <div className="mb-2 flex justify-between text-sm"><span className="font-medium">{label}</span><span className="text-slate-500 dark:text-slate-400">{text}</span></div>
      <progress value={Math.min(value, max)} max={max || 1} aria-label={label} />
    </div>
  );
}

export default function ServerStatus() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [services, setServices] = useState<Service[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");

  useEffect(() => {
    let alive = true;
    const tick = () => api.stats().then((s) => alive && setStats(s)).catch((e) => alive && setError(String(e.message)));
    tick();
    const t = setInterval(tick, 3000);
    return () => { alive = false; clearInterval(t); };
  }, []);

  const loadServices = () => api.services().then((r) => setServices(r.services)).catch((e) => setError(String(e.message)));
  useEffect(() => { loadServices(); const t = setInterval(loadServices, 15000); return () => clearInterval(t); }, []);

  const mail = useMailServer(true, loadServices);
  const [mailForm, setMailForm] = useState(false);
  const mailMissing = mail.status && !mail.status.installed ? mail.status : null;

  async function op(name: string, action: string) {
    setBusy(name + action); setError("");
    try { await api.serviceOp(name, action); await loadServices(); }
    catch (e) { setError(e instanceof Error ? e.message : "failed"); }
    finally { setBusy(""); }
  }

  return (
    <div className="space-y-6">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {stats && (
        <>
          <div className="text-sm text-slate-500 dark:text-slate-400">{stats.hostname} · up {fmtUptime(stats.uptime_secs)} · load {stats.load.map((l) => l.toFixed(2)).join(" ")} · {stats.num_cpu} CPU</div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Meter label="CPU" value={stats.cpu_percent} max={100} text={`${stats.cpu_percent.toFixed(1)}%`} />
            <Meter label="Memory" value={stats.mem_used} max={stats.mem_total} text={`${fmtBytes(stats.mem_used)} / ${fmtBytes(stats.mem_total)}`} />
            <Meter label="Disk /" value={stats.disk_used} max={stats.disk_total} text={`${fmtBytes(stats.disk_used)} / ${fmtBytes(stats.disk_total)}`} />
            <Meter label="Swap" value={stats.swap_used} max={stats.swap_total} text={`${fmtBytes(stats.swap_used)} / ${fmtBytes(stats.swap_total)}`} />
          </div>
          <div className="card text-sm">Network since boot: ↓ {fmtBytes(stats.net_rx_bytes)} · ↑ {fmtBytes(stats.net_tx_bytes)}</div>
        </>
      )}
      <section aria-labelledby="svc">
        <h2 id="svc" className="mb-2 text-lg font-semibold">Services</h2>
        <div className="card overflow-x-auto p-0">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="p-3">Service</th><th className="p-3">State</th><th className="p-3 text-right">Actions</th></tr></thead>
            <tbody>
              {services.map((s) => {
                const locked = s.name.startsWith("hostrix-");
                return (
                  <tr key={s.name} className="border-t border-slate-200 dark:border-slate-700">
                    <td className="p-3 font-medium">{s.name}</td>
                    <td className="p-3"><span className={s.active === "active" ? "text-green-600 dark:text-green-400" : s.active === "inactive" ? "text-slate-500" : "text-red-600 dark:text-red-400"}>{s.active}</span></td>
                    <td className="p-3 text-right space-x-1">
                      {locked ? <span className="text-xs text-slate-400">managed by installer</span> : ["start", "stop", "restart"].map((a) => (
                        <button key={a} className="btn-ghost" disabled={busy !== ""} onClick={() => op(s.name, a)}>{a}</button>
                      ))}
                    </td>
                  </tr>
                );
              })}
              {mailMissing && (
                <>
                  <tr className="border-t border-slate-200 dark:border-slate-700">
                    <td className="p-3 font-medium">postfix, dovecot, rspamd</td>
                    <td className="p-3"><span className={mailMissing.state === "failed" ? "text-red-600 dark:text-red-400" : "text-slate-500"}>{mailStateLabel(mailMissing)}</span></td>
                    <td className="p-3 text-right">{!mail.working && !mailForm && <button className="btn" onClick={() => setMailForm(true)}>Install mail server</button>}</td>
                  </tr>
                  {(mailForm || mail.working) && (
                    <tr><td className="p-3" colSpan={3}><MailInstallForm status={mailMissing} onStarted={() => { setMailForm(false); mail.reload(); }} onCancel={mailForm ? () => setMailForm(false) : undefined} /></td></tr>
                  )}
                </>
              )}
              {services.length === 0 && <tr><td className="p-3 text-slate-500" colSpan={3}>No data yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
