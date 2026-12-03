import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, PhpCatalog, PhpItem } from "../api";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

// End of security support, from php.net/supported-versions.
const ended = ["7.1", "7.2", "7.3", "7.4", "8.0", "8.1"];
const support = (v: string) => (ended.includes(v) ? "No security updates" : v === "8.2" ? "Security updates end December 2026" : "Supported");

const busy = (i: PhpItem) => i.state === "queued" || i.state === "installing";
const status = (i: PhpItem) => (i.state === "queued" ? "Waiting" : i.state === "installing" ? "Installing…" : i.state === "failed" ? "Failed" : i.installed ? "Installed" : "Not installed");

export default function PhpVersions() {
  const [cat, setCat] = useState<PhpCatalog | null>(null);
  const [chosen, setChosen] = useState(""); // version waiting for the password
  const [password, setPassword] = useState("");
  const [accept, setAccept] = useState(false);
  const [error, setError] = useState("");
  const [sending, setSending] = useState(false);

  const load = useCallback(() => api.phpCatalog().then(setCat).catch((e) => setError(errMsg(e))), []);
  useEffect(() => { load(); }, [load]);

  const working = cat?.items.some(busy) ?? false;
  useEffect(() => {
    if (!working) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [working, load]);

  async function install(e: FormEvent) {
    e.preventDefault();
    if (ended.includes(chosen) && !window.confirm(`PHP ${chosen} no longer gets security updates. Sites using it can be attacked through known flaws. Install it anyway?`)) return;
    setError(""); setSending(true);
    try { await api.phpInstall(chosen, password, accept); setChosen(""); setPassword(""); setAccept(false); await load(); }
    catch (err) { setError(errMsg(err)); }
    finally { setSending(false); }
  }

  async function makeDefault(v: string) {
    setError("");
    try { await api.phpSetDefault(v); await load(); }
    catch (err) { setError(errMsg(err)); }
  }

  if (!cat) return error ? <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p> : <p className="text-sm text-slate-500">Loading…</p>;

  return (
    <div className="max-w-3xl space-y-4">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      <section className="card space-y-3">
        <h2 className="text-lg font-semibold">PHP versions</h2>
        <p className="text-sm text-slate-500">Installed versions can be chosen for each domain and subdomain. New domains get the default version.</p>
        {!cat.supported && <p className="text-sm text-amber-600 dark:text-amber-400">Installing versions from the panel is available on Ubuntu only.</p>}
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className="py-1 pr-3">Version</th><th className="pr-3">Status</th><th className="pr-3">Support</th><th className="text-right">Action</th></tr></thead>
            <tbody>
              {cat.items.map((i) => {
                const ready = i.installed && !busy(i) && i.state !== "failed";
                return (
                  <tr key={i.version} className="border-t border-slate-200 align-top dark:border-slate-700">
                    <td className="py-2 pr-3 font-mono">{i.version}</td>
                    <td className="py-2 pr-3">
                      <span className={"whitespace-nowrap " + (i.state === "failed" ? "text-red-600 dark:text-red-400" : ready ? "text-green-700 dark:text-green-400" : "")}>{status(i)}</span>
                      {i.message && <details className="mt-1 max-w-xs text-xs text-slate-500"><summary>Why</summary><pre className="max-h-40 overflow-auto whitespace-pre-wrap">{i.message}</pre></details>}
                    </td>
                    <td className={"py-2 pr-3 " + (ended.includes(i.version) ? "text-amber-600 dark:text-amber-400" : "")}>{support(i.version)}</td>
                    <td className="whitespace-nowrap py-2 text-right">
                      {ready ? (cat.default === i.version ? <span className="font-medium">Default</span> : <button className="btn-ghost" onClick={() => makeDefault(i.version)}>Set as default</button>)
                        : cat.supported && !busy(i) ? <button className="btn-ghost" onClick={() => { setChosen(i.version); setError(""); }}>{i.state === "failed" ? "Try again" : "Install"}</button> : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {working && <p role="status" className="text-sm font-medium">Installing can take several minutes. You may leave this page.</p>}
      </section>
      {chosen && (
        <form onSubmit={install} className="card space-y-3">
          <h3 className="font-semibold">Install PHP {chosen}</h3>
          <p className="text-sm text-slate-500">Includes the extensions Laravel needs, and Composer if the server does not have it.</p>
          {!cat.repo_added && (
            <label className="flex gap-2 text-sm">
              <input type="checkbox" checked={accept} onChange={(e) => setAccept(e.target.checked)} required />
              <span>Add the third-party package source <span className="font-mono">ppa:ondrej/php</span> to this server. It is not maintained by Ubuntu or Hostrix.</span>
            </label>
          )}
          <div className="flex flex-wrap gap-2">
            <input type="password" autoFocus key={chosen} autoComplete="current-password" aria-label="Your password" className="input !w-64" placeholder="Confirm your password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            <button className="btn" disabled={sending}>{sending ? "Starting…" : "Install"}</button>
            <button type="button" className="btn-ghost" onClick={() => { setChosen(""); setPassword(""); }}>Cancel</button>
          </div>
        </form>
      )}
    </div>
  );
}
