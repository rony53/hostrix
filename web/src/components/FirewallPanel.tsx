// The nftables firewall: standard services, extra port rules and the confirm-or-undo step.
import { FormEvent, useEffect, useState } from "react";
import { FirewallConfig, FirewallRule, FirewallStatus, protection } from "../apiProtection";

interface Props { status: FirewallStatus; busy: boolean; run: (fn: () => Promise<FirewallStatus>) => Promise<boolean> }

const emptyRule = { action: "allow" as const, protocol: "tcp" as const, ports: "", source: "", comment: "" };

export default function FirewallPanel({ status, busy, run }: Props) {
  const [draft, setDraft] = useState<FirewallConfig>(status.config);
  const [rule, setRule] = useState<{ action: "allow" | "deny"; protocol: "tcp" | "udp"; ports: string; source: string; comment: string }>(emptyRule);
  const [ruleError, setRuleError] = useState("");
  const [left, setLeft] = useState(0);
  const saved = JSON.stringify(status.config);
  const dirty = JSON.stringify(draft) !== saved;
  useEffect(() => { setDraft(status.config); }, [saved]);

  useEffect(() => {
    if (!status.deadline) return;
    const tick = () => {
      const s = Math.max(0, Math.min(90, Math.round(status.deadline! - Date.now() / 1000)));
      setLeft(s);
      if (s === 0) setTimeout(() => run(protection.firewall), 7000); // the server has undone it by then
    };
    tick();
    const t = setInterval(tick, 1000);
    return () => clearInterval(t);
  }, [status.deadline]);

  function addRule(e: FormEvent) {
    e.preventDefault();
    const m = /^\s*(\d{1,5})(?:\s*-\s*(\d{1,5}))?\s*$/.exec(rule.ports);
    const from = Number(m?.[1]), to = Number(m?.[2] ?? m?.[1]);
    if (!m || from < 1 || to > 65535 || to < from) { setRuleError("Enter a port such as 8080, or a range such as 5000-5010."); return; }
    const r: FirewallRule = { action: rule.action, protocol: rule.protocol, port_from: from, port_to: to };
    if (rule.source.trim()) r.source = rule.source.trim();
    if (rule.comment.trim()) r.comment = rule.comment.trim();
    setDraft({ ...draft, rules: [...draft.rules, r] });
    setRule(emptyRule); setRuleError("");
  }

  const toggleService = (id: string) => setDraft({ ...draft, closed_services: draft.closed_services.includes(id) ? draft.closed_services.filter((s) => s !== id) : [...draft.closed_services, id] });
  const waiting = !!status.deadline;
  const frozen = busy || waiting || !status.available;
  const portText = (r: FirewallRule) => (r.port_from === r.port_to ? `${r.port_from}` : `${r.port_from}-${r.port_to}`) + "/" + r.protocol;

  return (
    <section className="card space-y-4" aria-labelledby="fw">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="fw" className="text-lg font-semibold">Firewall (nftables)</h2>
        <span className={`text-sm font-medium ${status.config.enabled ? "text-green-600 dark:text-green-400" : "text-slate-500"}`}>{status.config.enabled ? "On: only the open ports can be reached" : "Off: ports are not filtered"}</span>
      </div>
      {!status.available && <p className="text-sm text-amber-600 dark:text-amber-400">nftables is not installed. Run <code>apt-get install nftables</code> on the server.</p>}
      {status.conflict && <p className="text-sm text-amber-600 dark:text-amber-400">{status.conflict}</p>}
      {waiting && (
        <div role="alert" className="sticky top-2 z-10 flex flex-wrap items-center gap-3 rounded border border-amber-400 bg-amber-50 p-3 text-sm dark:bg-amber-950">
          <span className="flex-1">The new rules are active. Check that you can still reach your server, then keep them. They are undone in <strong>{left} s</strong>.</span>
          <button className="btn" disabled={busy} onClick={() => run(protection.keep)}>Keep these rules</button>
          <button className="btn-ghost" disabled={busy} onClick={() => run(protection.undo)}>Undo now</button>
        </div>
      )}

      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="py-2">Service</th><th className="py-2">Ports</th><th className="py-2 text-right">Open</th></tr></thead>
          <tbody>
            {(status.services ?? []).map((s) => (
              <tr key={s.id} className="border-t border-slate-200 dark:border-slate-700">
                <td className="py-2 font-medium">{s.name}</td>
                <td className="py-2 text-slate-500">{s.ports}</td>
                <td className="py-2 text-right">
                  {s.locked ? <span className="text-xs text-slate-400">always open</span>
                    : <input type="checkbox" aria-label={`Open ${s.name}`} checked={!draft.closed_services.includes(s.id)} disabled={frozen} onChange={() => toggleService(s.id)} />}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="space-y-2">
        <h3 className="font-medium">Extra port rules</h3>
        {draft.rules.length === 0 ? <p className="text-sm text-slate-500">No extra rules.</p> : (
          <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-700">
            {draft.rules.map((r, i) => (
              <li key={i} className="flex flex-wrap items-center gap-3 py-2">
                <span className={r.action === "allow" ? "font-medium text-green-600 dark:text-green-400" : "font-medium text-red-600 dark:text-red-400"}>{r.action === "allow" ? "Open" : "Close"}</span>
                <span className="font-mono">{portText(r)}</span>
                <span className="text-slate-500">{r.source ? `from ${r.source}` : "for everyone"}</span>
                <span className="flex-1 text-slate-500">{r.comment}</span>
                <button className="btn-ghost" disabled={frozen} onClick={() => setDraft({ ...draft, rules: draft.rules.filter((_, j) => j !== i) })}>Remove</button>
              </li>
            ))}
          </ul>
        )}
        <form onSubmit={addRule} className="flex flex-wrap items-end gap-2" aria-label="Add a port rule">
          <div><label className="label" htmlFor="fw-action">Action</label><select id="fw-action" className="input !w-28" value={rule.action} onChange={(e) => setRule({ ...rule, action: e.target.value as "allow" | "deny" })}><option value="allow">Open</option><option value="deny">Close</option></select></div>
          <div><label className="label" htmlFor="fw-ports">Port or range</label><input id="fw-ports" className="input !w-32" value={rule.ports} placeholder="8080" required onChange={(e) => setRule({ ...rule, ports: e.target.value })} /></div>
          <div><label className="label" htmlFor="fw-proto">Protocol</label><select id="fw-proto" className="input !w-24" value={rule.protocol} onChange={(e) => setRule({ ...rule, protocol: e.target.value as "tcp" | "udp" })}><option value="tcp">TCP</option><option value="udp">UDP</option></select></div>
          <div><label className="label" htmlFor="fw-src">Only from (optional)</label><input id="fw-src" className="input !w-44" value={rule.source} placeholder="203.0.113.0/24" onChange={(e) => setRule({ ...rule, source: e.target.value })} /></div>
          <div><label className="label" htmlFor="fw-note">Note (optional)</label><input id="fw-note" className="input !w-44" value={rule.comment} maxLength={200} onChange={(e) => setRule({ ...rule, comment: e.target.value })} /></div>
          <button className="btn-ghost" disabled={frozen}>Add rule</button>
        </form>
        {ruleError && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{ruleError}</p>}
      </div>

      <div className="flex flex-wrap gap-2">
        {status.config.enabled ? (
          <>
            <button className="btn" disabled={frozen || !dirty} onClick={() => run(() => protection.setFirewall(draft))}>Apply changes</button>
            <button className="btn-danger" disabled={frozen} onClick={() => run(() => protection.setFirewall({ ...draft, enabled: false }))}>Switch firewall off</button>
          </>
        ) : (
          <>
            <button className="btn" disabled={frozen || !!status.conflict} onClick={() => run(() => protection.setFirewall({ ...draft, enabled: true }))}>Switch firewall on</button>
            <button className="btn-ghost" disabled={frozen || !dirty} onClick={() => run(() => protection.setFirewall(draft))}>Save without switching on</button>
          </>
        )}
        {dirty && !waiting && <button className="btn-ghost" disabled={busy} onClick={() => setDraft(status.config)}>Discard changes</button>}
      </div>
    </section>
  );
}
