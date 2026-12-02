import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, UpdateInfo } from "../api";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

export default function Update() {
  const [info, setInfo] = useState<UpdateInfo | null>(null);
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [target, setTarget] = useState(""); // version being installed, while we wait for it
  const [checking, setChecking] = useState(false);

  const check = useCallback(() => {
    setChecking(true); setError("");
    api.updateCheck().then(setInfo).catch((e) => setError(errMsg(e))).finally(() => setChecking(false));
  }, []);
  useEffect(check, [check]);

  // While installing, the panel restarts: request errors are expected, so keep polling.
  useEffect(() => {
    if (!target) return;
    const t = setInterval(() => {
      api.updateCheck().then((i) => {
        if (i.last && i.last.to === target && i.last.state !== "running") {
          setInfo(i); setTarget("");
          if (i.last.state === "success") setTimeout(() => window.location.reload(), 2500);
        }
      }).catch(() => undefined);
    }, 4000);
    return () => clearInterval(t);
  }, [target]);

  async function install(e: FormEvent) {
    e.preventDefault();
    if (!info || !window.confirm(`Install version ${info.latest} now? The panel restarts and is unavailable for about a minute. Websites keep running.`)) return;
    setError("");
    try { await api.updateApply(info.latest, password); setPassword(""); setTarget(info.latest); }
    catch (err) { setError(errMsg(err)); }
  }

  return (
    <div className="max-w-2xl space-y-4">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      <section className="card space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-lg font-semibold">Update Hostrix</h2>
          <button className="btn-ghost" onClick={check} disabled={checking || target !== ""}>{checking ? "Checking…" : "Check again"}</button>
        </div>
        {!info ? <p className="text-sm text-slate-500">{checking ? "Looking for a newer release on GitHub…" : "No information yet."}</p> : (
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-slate-500">Installed</dt><dd className="font-mono">{info.current}</dd>
            <dt className="text-slate-500">Latest release</dt><dd className="font-mono">{info.latest || "unknown"}</dd>
          </dl>
        )}
        {info && !info.configured && <p className="text-sm text-amber-600 dark:text-amber-400">Updates are disabled: this build contains no release signing key. See docs/updates.md.</p>}
        {info?.problem && <p className="text-sm text-amber-600 dark:text-amber-400">Could not check: {info.problem}</p>}
        {info?.notes && <pre className="max-h-60 overflow-auto whitespace-pre-wrap rounded bg-slate-100 p-3 text-xs dark:bg-slate-900">{info.notes}</pre>}
        {target ? (
          <p role="status" className="text-sm font-medium">Installing {target}… the panel is restarting. Keep this page open.</p>
        ) : info?.available ? (
          <form onSubmit={install} className="flex flex-wrap gap-2">
            <input type="password" autoComplete="current-password" aria-label="Your password" className="input !w-64" placeholder="Confirm your password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            <button className="btn">Update to {info.latest}</button>
          </form>
        ) : info?.configured && !info.problem ? <p className="text-sm text-green-700 dark:text-green-400">You have the latest version.</p> : null}
      </section>
      {info?.last && (
        <section className="card text-sm">
          <h3 className="mb-1 font-semibold">Last update</h3>
          <p className={info.last.state === "failed" ? "text-red-600 dark:text-red-400" : ""}>{info.last.from} → {info.last.to}: {info.last.state}. {info.last.message}</p>
          <p className="text-xs text-slate-500">{new Date(info.last.time).toLocaleString()}</p>
        </section>
      )}
    </div>
  );
}
