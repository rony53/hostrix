import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, Domain, User } from "../api";
import { api4, GitDeploy, GitDetail, NodeApp } from "../api4";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";
import { Block, outline, outlineDanger, PageHead, panel } from "../components/DbUi";
import { FullPath, homePath } from "../components/HomePath";
import Modal from "../components/Modal";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

function Copy({ label, value }: { label: string; value: string }) {
  const [done, setDone] = useState(false);
  return (
    <div>
      <span className="label">{label}</span>
      <div className="flex items-start gap-2">
        <code className="block flex-1 break-all rounded bg-slate-100 p-2 text-xs dark:bg-slate-900">{value}</code>
        <button type="button" className={outline} onClick={() => navigator.clipboard?.writeText(value).then(() => setDone(true)).catch(() => undefined)}>{done ? "Copied" : "Copy"}</button>
      </div>
    </div>
  );
}

function Setup({ detail, onSave, onClose }: { detail: GitDetail; onSave: (b: { branch: string; auto_deploy: boolean }) => void; onClose: () => void }) {
  const d = detail.deployment;
  const [branch, setBranch] = useState(d.branch);
  const [auto, setAuto] = useState(d.auto_deploy);
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); onSave({ branch: branch.trim(), auto_deploy: auto }); }}>
      <Copy label="1. Private repository: add this deploy key (read access is enough)" value={d.public_key} />
      <Copy label="2. Deploy on push: webhook URL (content type application/json)" value={window.location.origin + detail.webhook_path} />
      <Copy label="3. Webhook secret (GitLab: secret token)" value={detail.webhook_secret} />
      <p className="text-xs text-slate-500 dark:text-slate-400">The Git server must be able to reach this address: a panel on a private network address cannot receive pushes. With the panel's self-signed certificate, turn off SSL verification for the webhook.</p>
      <div><label className="label" htmlFor="gsb">Branch</label><input id="gsb" className="input" value={branch} onChange={(e) => setBranch(e.target.value)} required /></div>
      <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} /> Deploy automatically when this branch is pushed</label>
      <div className="flex justify-end gap-2"><button type="button" className="btn-ghost" onClick={onClose}>Close</button><button className="btn">Save</button></div>
    </form>
  );
}

export default function Git({ me }: { me: User }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [list, setList] = useState<GitDeploy[]>([]);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [apps, setApps] = useState<NodeApp[]>([]);
  const [repo, setRepo] = useState("");
  const [branch, setBranch] = useState("main");
  const [dir, setDir] = useState("");
  const [setup, setSetup] = useState<GitDetail | null>(null);
  const [log, setLog] = useState<GitDeploy | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const ready = !manager || accountId !== undefined;

  const load = useCallback(() => {
    if (!ready) return;
    api4.gitList(accountId).then((r) => setList(r.deployments)).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);
  useEffect(load, [load]);
  useEffect(() => {
    if (!ready) return;
    api.domains(accountId).then((r) => setDomains(r.domains.filter((d) => d.type !== "alias"))).catch(() => undefined);
    api4.apps(accountId).then((r) => setApps(r.apps)).catch(() => undefined);
  }, [accountId, ready]);
  // a push starts deployments without this page doing anything: follow them while they run
  const running = list.some((d) => d.running);
  useEffect(() => {
    if (!running) return;
    const t = window.setInterval(load, 3000);
    return () => window.clearInterval(t);
  }, [running, load]);

  const run = async (label: string, fn: () => Promise<unknown>, ok: string) => {
    setBusy(label); setError(""); setNote("");
    try { await fn(); if (ok) setNote(ok); return true; } catch (e) { setError(errMsg(e)); return false; } finally { setBusy(""); load(); }
  };
  const open = (id: number) => run("", async () => setSetup(await api4.gitGet(id)), "");
  async function create(e: FormEvent) {
    e.preventDefault();
    await run("Adding…", async () => {
      const r = await api4.gitCreate({ repo: repo.trim(), branch: branch.trim(), dir: homePath(dir) }, accountId);
      setRepo(""); setDir("");
      setSetup(await api4.gitGet(r.deployment.id));
    }, "Repository added. Add the deploy key if it is private, then press Deploy.");
  }
  const deploy = (d: GitDeploy) => run("Deploying (this can take a few minutes)…", async () => {
    const r = await api4.gitDeploy(d.id);
    if (r.deployment.status !== "ok") { setLog(r.deployment); throw new Error("The deployment failed."); }
    setNote(`Deployed ${r.deployment.commit}`);
  }, "");

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      <PageHead title="Git Deploy" />
      {busy && <p role="status" className="text-sm font-medium">{busy}</p>}
      {error && <p role="alert" className="whitespace-pre-wrap text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}

      <Block title="Your Repositories" text="Deploying overwrites the files the repository contains. Other files in the folder are left in place.">
        <div className={panel}>
          <table className="w-full text-sm">
            <thead><tr className="border-b border-slate-200 text-left text-xs text-slate-500 dark:border-slate-700"><th className="p-3">Repository</th><th className="p-3">Folder</th><th className="p-3">Last deployment</th><th className="p-3 text-right">Actions</th></tr></thead>
            <tbody>
              {list.map((d) => (
                <tr key={d.id} className="border-b border-slate-200 last:border-0 dark:border-slate-700">
                  <td className="p-3"><div className="break-all font-mono text-xs">{d.repo}</div><div className="text-xs text-slate-500">branch {d.branch}{d.auto_deploy ? ", deploys on push" : ""}</div></td>
                  <td className="break-all p-3 font-mono text-xs">{d.dir}</td>
                  <td className="p-3">
                    <span className={d.running ? "text-slate-500" : d.status === "ok" ? "text-green-600" : d.status === "failed" ? "text-red-600" : "text-slate-500"}>{d.running ? "running…" : d.status === "never" ? "not yet" : d.status}</span>
                    {d.commit && <div className="text-xs text-slate-500">{d.commit}</div>}
                    {d.deployed_at && <div className="text-xs text-slate-500">{new Date(d.deployed_at).toLocaleString()}</div>}
                  </td>
                  <td className="space-x-1 p-3 text-right">
                    <button className={outline} disabled={!!busy || d.running} onClick={() => deploy(d)}>Deploy</button>
                    <button className={outline} onClick={() => open(d.id)}>Setup</button>
                    <button className={outline} onClick={() => setLog(d)}>Output</button>
                    <button className={outlineDanger} disabled={!!busy || d.running} onClick={() => { if (window.confirm(`Remove ${d.repo}? The deployed files are kept.`)) run("Removing…", () => api4.gitDelete(d.id), "Repository removed."); }}>Delete</button>
                  </td>
                </tr>))}
              {list.length === 0 && <tr><td colSpan={4} className="p-3 text-slate-500">No repositories yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </Block>

      <Block title="Add Repository" text="Use git@host:owner/repo.git for a private repository, or an https:// address for a public one. To deploy a Node.js app, choose its folder: packages are installed and it is restarted.">
        <form className="card space-y-3" onSubmit={create}>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="sm:col-span-2"><label className="label" htmlFor="gr">Repository</label><input id="gr" className="input font-mono" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="git@github.com:you/site.git" required /></div>
            <div><label className="label" htmlFor="gb">Branch</label><input id="gb" className="input" value={branch} onChange={(e) => setBranch(e.target.value)} required /></div>
            <div><label className="label" htmlFor="gd">Deploy into (folder in your home)</label>
              <input id="gd" className="input font-mono" list="gdirs" value={dir} onChange={(e) => setDir(e.target.value)} placeholder="domains/example.com/public_html" required />
              <FullPath user={manager ? customers.find((c) => c.id === accountId)?.linux_user : me.linux_user} path={dir} />
              <datalist id="gdirs">
                {domains.map((d) => <option key={`d${d.id}`} value={d.docroot}>{d.name}</option>)}
                {apps.map((a) => <option key={`a${a.id}`} value={a.app_root}>Node.js app {a.name}</option>)}
              </datalist>
            </div>
          </div>
          <div className="flex justify-end"><button className="btn" disabled={!!busy}>Add repository</button></div>
        </form>
      </Block>

      {setup && <Modal wide title={`Setup: ${setup.deployment.repo}`} onClose={() => setSetup(null)}>
        <Setup detail={setup} onClose={() => setSetup(null)} onSave={async (b) => { await run("Saving…", () => api4.gitUpdate(setup.deployment.id, b), "Saved."); setSetup(null); }} />
      </Modal>}
      {log && <Modal wide title={`Output: ${log.repo}`} onClose={() => setLog(null)}>
        <pre className="max-h-[60vh] overflow-auto whitespace-pre-wrap rounded bg-slate-900 p-3 text-xs text-slate-100">{log.output || "No output."}</pre>
        <div className="mt-3 flex justify-end"><button className="btn-ghost" onClick={() => setLog(null)}>Close</button></div>
      </Modal>}
    </div>
  );
}
