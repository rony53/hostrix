// Fail2ban, CrowdSec and ModSecurity: install, switch on and off, adjust and look after.
import { FormEvent, ReactNode, useEffect, useState } from "react";
import { Fail2banSettings, GuardStatus, GuardTool, protection, Tool, WAFSettings } from "../apiProtection";

export interface GuardProps { status: GuardStatus; busy: boolean; run: (fn: () => Promise<GuardStatus>) => Promise<boolean> }

const words = (s: string) => s.split(/[\s,]+/).filter(Boolean);

function Shell({ id, title, about, tool, state, props, power, children }: {
  id: Tool; title: string; about: string; tool: GuardTool; state?: string; props: GuardProps; power: boolean; children?: ReactNode;
}) {
  const [password, setPassword] = useState("");
  const [share, setShare] = useState(false);
  const installing = tool.state === "queued" || tool.state === "installing";
  const label = state ?? (installing ? "Installing…" : !tool.installed ? "Not installed" : tool.running ? "Running" : "Stopped");
  async function install(e: FormEvent) {
    e.preventDefault();
    if (await props.run(() => protection.install(id, password, share))) setPassword("");
  }
  return (
    <section className="card space-y-3" aria-labelledby={`g-${id}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id={`g-${id}`} className="text-lg font-semibold">{title}</h2>
        <span className="text-sm font-medium text-slate-500 dark:text-slate-400">{label}</span>
      </div>
      <p className="text-sm text-slate-500 dark:text-slate-400">{about}</p>
      {tool.state === "failed" && <p role="alert" className="break-words text-sm text-red-600 dark:text-red-400">The installation failed: {tool.message}</p>}
      {!tool.installed || tool.state === "failed" || installing ? (
        !props.status.supported ? <p className="text-sm text-amber-600 dark:text-amber-400">Installing from the panel works on Ubuntu 24.04 only.</p>
          : installing ? <p role="status" className="text-sm">This takes a few minutes. You can leave this page.</p> : (
            <form onSubmit={install} className="space-y-2">
              {id === "crowdsec" && (
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" checked={share} required onChange={(e) => setShare(e.target.checked)} />
                  <span>I agree that CrowdSec sends the addresses that attack this server to crowdsec.net. In return the server receives its list of known bad addresses.</span>
                </label>
              )}
              <div className="flex flex-wrap items-end gap-2">
                <div><label className="label" htmlFor={`pw-${id}`}>Your password</label><input id={`pw-${id}`} type="password" autoComplete="current-password" className="input !w-64" value={password} required onChange={(e) => setPassword(e.target.value)} /></div>
                <button className="btn" disabled={props.busy}>Install {title.split(" ")[0]}</button>
              </div>
            </form>
          )
      ) : (
        <>
          {power && <button className={tool.running ? "btn-danger" : "btn"} disabled={props.busy} onClick={() => props.run(() => protection.power(id, !tool.running))}>{tool.running ? "Switch off" : "Switch on"}</button>}
          {children}
        </>
      )}
    </section>
  );
}

export function Fail2banPanel(props: GuardProps & { unblock: (ip: string) => void }) {
  const tool = props.status.fail2ban;
  const saved = JSON.stringify(tool.settings);
  const [s, setS] = useState<Fail2banSettings>(tool.settings);
  const [ignore, setIgnore] = useState("");
  useEffect(() => { setS(tool.settings); setIgnore((tool.settings.ignore ?? []).join(" ")); }, [saved]);
  const save = (e: FormEvent) => { e.preventDefault(); props.run(() => protection.setFail2ban({ ...s, ignore: words(ignore) })); };
  const number = (id: "ban_minutes" | "find_minutes" | "max_retry", label: string) => (
    <div><label className="label" htmlFor={`f2b-${id}`}>{label}</label><input id={`f2b-${id}`} type="number" min={1} className="input !w-36" value={s[id]} required onChange={(e) => setS({ ...s, [id]: Number(e.target.value) })} /></div>
  );
  return (
    <Shell id="fail2ban" title="Fail2ban" about="Blocks addresses that keep guessing passwords on SSH, FTP, mail and this panel." tool={tool} props={props} power>
      <form onSubmit={save} className="flex flex-wrap items-end gap-2">
        {number("max_retry", "Failures allowed")}
        {number("find_minutes", "Within (minutes)")}
        {number("ban_minutes", "Block for (minutes)")}
        <div><label className="label" htmlFor="f2b-ignore">Never block these addresses</label><input id="f2b-ignore" className="input !w-64" value={ignore} placeholder="your office address" onChange={(e) => setIgnore(e.target.value)} /></div>
        <button className="btn-ghost" disabled={props.busy}>Save settings</button>
      </form>
      {(tool.jails ?? []).map((j) => (
        <div key={j.name} className="border-t border-slate-200 pt-2 text-sm dark:border-slate-700">
          <span className="font-medium">{j.name}</span> <span className="text-slate-500">· {j.failed} recent failures · {j.banned.length} blocked</span>
          {j.banned.length > 0 && (
            <ul className="mt-1 flex flex-wrap gap-2">
              {j.banned.map((ip) => <li key={ip} className="flex items-center gap-1 font-mono">{ip}<button className="btn-ghost" disabled={props.busy} onClick={() => props.unblock(ip)}>Unblock</button></li>)}
            </ul>
          )}
        </div>
      ))}
    </Shell>
  );
}

export function CrowdSecPanel(props: GuardProps & { unblock: (ip: string) => void }) {
  const tool = props.status.crowdsec;
  const decisions = tool.decisions ?? [];
  return (
    <Shell id="crowdsec" title="CrowdSec" about="Blocks addresses with a bad reputation and scanners that probe your websites." tool={tool} props={props} power>
      {!tool.running ? null : decisions.length === 0 ? <p className="text-sm text-slate-500">This server has not blocked anyone itself. The shared list of known bad addresses is applied as well.</p> : (
        <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-700">
          {decisions.map((d, i) => (
            <li key={d.value + i} className="flex flex-wrap items-center gap-3 py-2">
              <span className="font-mono">{d.value}</span><span className="flex-1 break-all text-slate-500">{d.reason}</span><span className="text-slate-500">{d.duration} left</span>
              <button className="btn-ghost" disabled={props.busy} onClick={() => props.unblock(d.value)}>Unblock</button>
            </li>
          ))}
        </ul>
      )}
    </Shell>
  );
}

export function WAFPanel(props: GuardProps) {
  const tool = props.status.waf;
  const saved = JSON.stringify(tool.settings);
  const [s, setS] = useState<WAFSettings>(tool.settings);
  const [hosts, setHosts] = useState("");
  const [rules, setRules] = useState("");
  useEffect(() => { setS(tool.settings); setHosts((tool.settings.excluded_hosts ?? []).join(" ")); setRules((tool.settings.disabled_rules ?? []).join(" ")); }, [saved]);
  const apply = (next: WAFSettings) => props.run(() => protection.setWAF(next));
  const save = (e: FormEvent) => { e.preventDefault(); apply({ mode: s.mode, excluded_hosts: words(hosts.toLowerCase()), disabled_rules: words(rules).map(Number) }); };
  const mode = tool.settings.mode;
  const state = tool.installed && tool.state !== "failed" ? { off: "Off", detect: "Watching only", block: "Blocking attacks" }[mode] : undefined;
  const events = tool.events ?? [];
  return (
    <Shell id="modsecurity" title="ModSecurity web firewall" about="Checks every web request against the OWASP rules for attacks such as SQL injection and cross-site scripting." tool={tool} state={state} props={props} power={false}>
      <form onSubmit={save} className="space-y-2">
        <div className="flex flex-wrap items-end gap-2">
          <div><label className="label" htmlFor="waf-mode">Mode</label>
            <select id="waf-mode" className="input !w-56" value={s.mode} onChange={(e) => setS({ ...s, mode: e.target.value as WAFSettings["mode"] })}>
              <option value="off">Off</option><option value="detect">Watch only (record, never block)</option><option value="block">Block attacks</option>
            </select></div>
          <div><label className="label" htmlFor="waf-hosts">Websites not checked</label><input id="waf-hosts" className="input !w-64" value={hosts} placeholder="shop.example.com" onChange={(e) => setHosts(e.target.value)} /></div>
          <div><label className="label" htmlFor="waf-rules">Rules switched off</label><input id="waf-rules" className="input !w-48" value={rules} placeholder="942100" onChange={(e) => setRules(e.target.value)} /></div>
          <button className="btn" disabled={props.busy}>{props.busy ? "Applying…" : "Apply"}</button>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400">Start with watch only for a few days. If normal visits appear below, switch that rule off before you start blocking.</p>
      </form>
      <h3 className="font-medium">Recent findings</h3>
      {events.length === 0 ? <p className="text-sm text-slate-500">Nothing recorded.</p> : (
        <div className="max-h-96 overflow-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="py-2">When</th><th>From</th><th>Request</th><th>Rule</th><th></th></tr></thead>
            <tbody>
              {events.map((e, i) => (
                <tr key={i} className="border-t border-slate-200 align-top dark:border-slate-700">
                  <td className="py-2 pr-2 text-slate-500">{e.time}</td>
                  <td className="pr-2 font-mono">{e.ip}</td>
                  <td className="break-all pr-2">{e.host}<span className="text-slate-500">{e.uri}</span></td>
                  <td className="pr-2">{e.rule_id} {e.message} <span className={e.blocked ? "text-red-600 dark:text-red-400" : "text-slate-500"}>({e.blocked ? "blocked" : "recorded"})</span></td>
                  <td className="py-1 text-right">
                    {e.rule_id >= 200000 && !tool.settings.disabled_rules.includes(e.rule_id) &&
                      <button className="btn-ghost" disabled={props.busy || mode === "off"} onClick={() => apply({ ...tool.settings, disabled_rules: [...tool.settings.disabled_rules, e.rule_id] })}>Switch rule off</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Shell>
  );
}
