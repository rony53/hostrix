import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, Domain, User } from "../api";
import { api4, AppInput, NodeApp } from "../api4";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";
import { Block, outline, outlineDanger, PageHead, panel } from "../components/DbUi";
import { FullPath, homePath } from "../components/HomePath";
import Modal from "../components/Modal";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

// "KEY=value" lines to a map; empty lines and lines without "=" are ignored.
const parseEnv = (text: string) => Object.fromEntries(text.split("\n").map((l) => l.trim()).filter((l) => l.includes("="))
  .map((l) => [l.slice(0, l.indexOf("=")).trim(), l.slice(l.indexOf("=") + 1)]));

function AppForm({ app, home, domains, label, submit, onCancel }: { app?: NodeApp; home?: string | null; domains: Domain[]; label: string; submit: (b: AppInput) => Promise<boolean>; onCancel?: () => void }) {
  const [name, setName] = useState(app?.name ?? "");
  const [dir, setDir] = useState(app?.app_root ?? "");
  const [entry, setEntry] = useState(app?.startup_file ?? "server.js");
  const [domain, setDomain] = useState(String(app?.domain_id ?? 0));
  const [env, setEnv] = useState("");
  const [replaceEnv, setReplaceEnv] = useState(!app);
  async function save(e: FormEvent) {
    e.preventDefault();
    const body: AppInput = { app_root: homePath(dir) || `apps/${name}`, startup_file: entry.trim(), domain_id: Number(domain) };
    if (!app) body.name = name;
    if (replaceEnv) body.env = parseEnv(env);
    if (await submit(body) && !app) { setName(""); setDir(""); setEnv(""); setDomain("0"); }
  }
  return (
    <form onSubmit={save} className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2">
        {!app && <div><label className="label" htmlFor="an">Name</label><input id="an" className="input" value={name} onChange={(e) => setName(e.target.value.toLowerCase())} pattern="[a-z0-9][a-z0-9\-]{0,30}" title="lowercase letters, digits and dashes" required /></div>}
        <div><label className="label" htmlFor="ad">Application folder (in your home)</label><input id="ad" className="input font-mono" value={dir} onChange={(e) => setDir(e.target.value)} placeholder={`apps/${name || "my-app"}`} /><FullPath user={home} path={dir || `apps/${name || "my-app"}`} />
          {dir.includes("public_html") && <p className="mt-1 text-xs text-amber-700 dark:text-amber-400">While the app is stopped, files in public_html can be downloaded from the website. A folder such as apps/{name || "my-app"} is safer.</p>}</div>
        <div><label className="label" htmlFor="as">Startup file</label><input id="as" className="input font-mono" value={entry} onChange={(e) => setEntry(e.target.value)} required /></div>
        <div><label className="label" htmlFor="am">Domain</label>
          <select id="am" className="input" value={domain} onChange={(e) => setDomain(e.target.value)}>
            <option value="0">Not connected</option>{domains.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}</select></div>
      </div>
      {app && <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={replaceEnv} onChange={(e) => setReplaceEnv(e.target.checked)} /> Replace the environment variables{app.env_keys.length > 0 && ` (now: ${app.env_keys.join(", ")})`}</label>}
      {replaceEnv && <div><label className="label" htmlFor="ae">Environment variables, one KEY=value per line</label>
        <textarea id="ae" className="input h-24 font-mono text-xs" value={env} onChange={(e) => setEnv(e.target.value)} placeholder={"DATABASE_URL=mysql://...\nAPI_KEY=..."} /></div>}
      <div className="flex justify-end gap-2">
        {onCancel && <button type="button" className="btn-ghost" onClick={onCancel}>Cancel</button>}
        <button className="btn">{label}</button>
      </div>
    </form>
  );
}

export default function Apps({ me }: { me: User }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [apps, setApps] = useState<NodeApp[]>([]);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [limit, setLimit] = useState(0);
  const [editing, setEditing] = useState<NodeApp | null>(null);
  const [logs, setLogs] = useState<{ title: string; text: string } | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const ready = !manager || accountId !== undefined;

  const load = useCallback(() => {
    if (!ready) return;
    api4.apps(accountId).then((r) => { setApps(r.apps); setLimit(r.max_apps); }).catch((e) => setError(errMsg(e)));
    api.domains(accountId).then((r) => setDomains(r.domains.filter((d) => d.type !== "alias"))).catch(() => undefined);
  }, [accountId, ready]);
  useEffect(load, [load]);

  const run = async (label: string, fn: () => Promise<unknown>, ok: string) => {
    setBusy(label); setError(""); setNote("");
    try { await fn(); if (ok) setNote(ok); return true; } catch (e) { setError(errMsg(e)); return false; } finally { setBusy(""); load(); }
  };
  const home = manager ? customers.find((c) => c.id === accountId)?.linux_user : me.linux_user;
  const domainName = (id: number | null) => domains.find((d) => d.id === id)?.name ?? "—";

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      <PageHead title="Node.js Apps" />
      {busy && <p role="status" className="text-sm font-medium">{busy}</p>}
      {error && <p role="alert" className="whitespace-pre-wrap text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}

      <Block title="Your Applications" text={`Your app must listen on 127.0.0.1 at the port in process.env.PORT. A started app connected to a domain answers that website. ${limit ? `${apps.length} of ${limit} used.` : ""}`}>
        <div className={panel}>
          <table className="w-full text-sm">
            <thead><tr className="border-b border-slate-200 text-left text-xs text-slate-500 dark:border-slate-700"><th className="p-3">Name</th><th className="p-3">Folder / file</th><th className="p-3">Domain</th><th className="p-3">Port</th><th className="p-3">State</th><th className="p-3 text-right">Actions</th></tr></thead>
            <tbody>
              {apps.map((a) => (
                <tr key={a.id} className="border-b border-slate-200 last:border-0 dark:border-slate-700">
                  <td className="p-3">{a.name}</td><td className="break-all p-3 font-mono text-xs">{a.app_root}/{a.startup_file}</td>
                  <td className="p-3">{domainName(a.domain_id)}</td><td className="p-3">{a.port}</td>
                  <td className="p-3"><span className={a.state === "active" ? "text-green-600" : a.state === "failed" ? "text-red-600" : "text-slate-500"}>{a.state === "active" ? "running" : a.state}</span></td>
                  <td className="space-x-1 p-3 text-right">
                    {a.status === "running" ? (<>
                      <button className={outline} disabled={!!busy} onClick={() => run("Restarting…", () => api4.appAction(a.id, "restart"), "Restarted.")}>Restart</button>
                      <button className={outline} disabled={!!busy} onClick={() => run("Stopping…", () => api4.appAction(a.id, "stop"), "Stopped.")}>Stop</button></>)
                      : <button className={outline} disabled={!!busy} onClick={() => run("Starting…", () => api4.appAction(a.id, "start"), "Started. Check the logs if the state is not running.")}>Start</button>}
                    <button className={outline} disabled={!!busy} onClick={() => run("Installing packages (this can take a minute)…", () => api4.appAction(a.id, "install"), "Packages installed.")}>npm install</button>
                    <button className={outline} onClick={() => run("", async () => { const r = await api4.appAction(a.id, "logs"); setLogs({ title: `Logs of ${a.name}`, text: r.output || "No output yet." }); }, "")}>Logs</button>
                    <button className={outline} onClick={() => setEditing(a)}>Edit</button>
                    <button className={outlineDanger} disabled={!!busy} onClick={() => { if (window.confirm(`Delete the application ${a.name}? Its files are kept.`)) run("Deleting…", () => api4.appDelete(a.id), "Application deleted."); }}>Delete</button>
                  </td>
                </tr>))}
              {apps.length === 0 && <tr><td colSpan={6} className="p-3 text-slate-500">No applications yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </Block>

      <Block title="Create Application" text="The folder is created for you. Upload your code into it with the File Manager or FTP, run npm install, then Start.">
        <div className="card"><AppForm home={home} domains={domains} label="Create application" submit={(b) => run("Creating…", () => api4.appCreate(b, accountId), "Application created.")} /></div>
      </Block>

      {editing && <Modal wide title={`Edit ${editing.name}`} onClose={() => setEditing(null)}>
        <AppForm app={editing} home={home} domains={domains} label="Save" onCancel={() => setEditing(null)}
          submit={async (b) => { const ok = await run("Saving…", () => api4.appUpdate(editing.id, b), "Saved."); setEditing(null); return ok; }} />
      </Modal>}
      {logs && <Modal wide title={logs.title} onClose={() => setLogs(null)}>
        <pre className="max-h-[60vh] overflow-auto whitespace-pre-wrap rounded bg-slate-900 p-3 text-xs text-slate-100">{logs.text}</pre>
        <div className="mt-3 flex justify-end"><button className="btn-ghost" onClick={() => setLogs(null)}>Close</button></div>
      </Modal>}
    </div>
  );
}
