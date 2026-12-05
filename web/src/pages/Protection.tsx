// Server protection for administrators: firewall, blocked addresses and the intrusion guards.
import { FormEvent, useEffect, useState } from "react";
import { FirewallStatus, GuardStatus, protection } from "../apiProtection";
import FirewallPanel from "../components/FirewallPanel";
import { CrowdSecPanel, Fail2banPanel, WAFPanel } from "../components/GuardPanels";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

const durations = [{ minutes: 60, label: "1 hour" }, { minutes: 1440, label: "1 day" }, { minutes: 10080, label: "1 week" }, { minutes: 0, label: "Until I remove it" }];

export default function Protection() {
  const [fw, setFw] = useState<FirewallStatus | null>(null);
  const [guards, setGuards] = useState<GuardStatus | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [ip, setIp] = useState("");
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState(1440);

  const loadFw = () => protection.firewall().then(setFw).catch((e) => setError(errMsg(e)));
  const loadGuards = () => protection.guards().then(setGuards).catch((e) => setError(errMsg(e)));
  useEffect(() => { loadFw(); loadGuards(); }, []);

  const installing = !!guards && [guards.fail2ban, guards.crowdsec, guards.waf].some((t) => t.state === "queued" || t.state === "installing");
  useEffect(() => {
    if (!installing) return;
    const t = setInterval(loadGuards, 5000);
    return () => clearInterval(t);
  }, [installing]);

  async function act<T>(fn: () => Promise<T>, show: (v: T) => void) {
    setBusy(true); setError("");
    try { show(await fn()); return true; }
    catch (e) { setError(errMsg(e)); return false; }
    finally { setBusy(false); }
  }
  const runFw = (fn: () => Promise<FirewallStatus>) => act(fn, setFw);
  const runGuards = (fn: () => Promise<GuardStatus>) => act(fn, setGuards);
  const unblock = async (address: string) => { if (await runFw(() => protection.unblock(address))) await loadGuards(); };

  async function block(e: FormEvent) {
    e.preventDefault();
    if (await runFw(() => protection.block(ip.trim(), reason.trim(), minutes))) { setIp(""); setReason(""); }
  }

  const blocks = fw?.blocks ?? [];
  return (
    <div className="space-y-6">
      {error && <p role="alert" className="sticky top-2 z-10 break-words rounded border border-red-400 bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">{error}</p>}
      {!fw ? <p className="text-sm text-slate-500">Loading the firewall…</p> : (
        <>
          <FirewallPanel status={fw} busy={busy} run={runFw} />
          <section className="card space-y-3" aria-labelledby="blocks">
            <h2 id="blocks" className="text-lg font-semibold">Blocked addresses</h2>
            <form onSubmit={block} className="flex flex-wrap items-end gap-2">
              <div><label className="label" htmlFor="b-ip">IP address or network</label><input id="b-ip" className="input !w-56" value={ip} placeholder="203.0.113.7" required onChange={(e) => setIp(e.target.value)} /></div>
              <div><label className="label" htmlFor="b-for">For</label><select id="b-for" className="input !w-44" value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>{durations.map((d) => <option key={d.minutes} value={d.minutes}>{d.label}</option>)}</select></div>
              <div><label className="label" htmlFor="b-why">Reason (optional)</label><input id="b-why" className="input !w-56" value={reason} maxLength={200} onChange={(e) => setReason(e.target.value)} /></div>
              <button className="btn" disabled={busy || !fw.available}>Block</button>
              <button type="button" className="btn-ghost" disabled={busy || !ip.trim()} onClick={() => unblock(ip.trim())}>Unblock everywhere</button>
            </form>
            <p className="text-xs text-slate-500 dark:text-slate-400">Blocking works even while the port filter is off. Unblocking also clears the address in Fail2ban and CrowdSec.</p>
            {blocks.length === 0 ? <p className="text-sm text-slate-500">You have not blocked any address.</p> : (
              <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-700">
                {blocks.map((b) => (
                  <li key={b.cidr} className="flex flex-wrap items-center gap-3 py-2">
                    <span className="font-mono">{b.cidr}</span><span className="flex-1 text-slate-500">{b.reason}</span>
                    <span className="text-slate-500">{b.expires ? `until ${new Date(b.expires * 1000).toLocaleString()}` : "no end date"}</span>
                    <button className="btn-ghost" disabled={busy} onClick={() => unblock(b.cidr)}>Unblock</button>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      )}
      {!guards ? <p className="text-sm text-slate-500">Loading the other protections…</p> : (
        <>
          <Fail2banPanel status={guards} busy={busy} run={runGuards} unblock={unblock} />
          <CrowdSecPanel status={guards} busy={busy} run={runGuards} unblock={unblock} />
          <WAFPanel status={guards} busy={busy} run={runGuards} />
        </>
      )}
    </div>
  );
}
