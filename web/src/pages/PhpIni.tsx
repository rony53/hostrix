import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, Domain, PhpPolicy, User } from "../api";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";
import { Block, outline, PageHead, panel } from "../components/DbUi";
import Modal from "../components/Modal";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

// The settings offered as fields, with the words people use for them.
const fields: { key: string; label: string; hint: string; options?: string[] }[] = [
  { key: "upload_max_filesize", label: "Max upload file size", hint: "e.g. 64M" },
  { key: "post_max_size", label: "Max POST size", hint: "at least the upload size" },
  { key: "memory_limit", label: "Memory limit", hint: "e.g. 256M" },
  { key: "max_execution_time", label: "Max execution time (seconds)", hint: "e.g. 60" },
  { key: "max_input_time", label: "Max input time (seconds)", hint: "e.g. 60" },
  { key: "max_input_vars", label: "Max input variables", hint: "e.g. 3000" },
  { key: "max_file_uploads", label: "Max files per upload", hint: "e.g. 20" },
  { key: "session.gc_maxlifetime", label: "Session lifetime (seconds)", hint: "e.g. 1440" },
  { key: "date.timezone", label: "Time zone", hint: "e.g. Asia/Dhaka" },
  { key: "display_errors", label: "Display errors", hint: "", options: ["On", "Off"] },
  { key: "allow_url_fopen", label: "Allow URL fopen", hint: "", options: ["On", "Off"] },
  { key: "file_uploads", label: "File uploads", hint: "", options: ["On", "Off"] },
];

const clean = (m: Record<string, string>) => Object.fromEntries(Object.entries(m).map(([k, v]) => [k, v.trim()]).filter(([, v]) => v !== ""));

function Fields({ prefix, values, onChange, note }: { prefix: string; values: Record<string, string>; onChange: (k: string, v: string) => void; note: (k: string) => string }) {
  return (
    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
      {fields.map((f) => (
        <div key={f.key}>
          <label className="label" htmlFor={prefix + f.key}>{f.label}</label>
          {f.options ? (
            <select id={prefix + f.key} className="input" value={values[f.key] ?? ""} onChange={(e) => onChange(f.key, e.target.value)}>
              <option value="">Default</option>{f.options.map((o) => <option key={o}>{o}</option>)}</select>
          ) : (
            <input id={prefix + f.key} className="input font-mono" value={values[f.key] ?? ""} placeholder={f.hint} onChange={(e) => onChange(f.key, e.target.value)} />
          )}
          <p className="mt-0.5 text-xs text-slate-500"><code>{f.key}</code> {note(f.key)}</p>
        </div>
      ))}
    </div>
  );
}

function ServerPolicy({ policy, onSaved }: { policy: PhpPolicy; onSaved: () => void }) {
  const [defaults, setDefaults] = useState(policy.defaults);
  const [limits, setLimits] = useState(policy.limits);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  async function save(e: FormEvent) {
    e.preventDefault(); setError(""); setNote(""); setBusy(true);
    try {
      const r = await api.savePhpPolicy(clean(defaults), clean(limits));
      setNote(`Saved and applied to ${r.applied} site(s).` + (r.failed.length ? ` Could not apply to: ${r.failed.join(", ")}.` : ""));
      onSaved();
    } catch (err) { setError(errMsg(err)); } finally { setBusy(false); }
  }
  return (
    <Block title="Server Settings" text="Administrator only. Defaults apply to every PHP site; limits are the most any site may use.">
      <form onSubmit={save} className="card space-y-4">
        {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
        {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
        <h3 className="font-medium">Limits</h3>
        <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-5">
          {Object.keys(policy.limits).sort().map((k) => (
            <div key={k}><label className="label" htmlFor={"lim-" + k}>{k}</label>
              <input id={"lim-" + k} className="input font-mono" value={limits[k] ?? ""} onChange={(e) => setLimits({ ...limits, [k]: e.target.value })} required />
              {policy.caps[k] && <p className="mt-0.5 text-xs text-slate-500">server maximum {policy.caps[k]}</p>}</div>
          ))}
        </div>
        <h3 className="font-medium">Defaults <span className="text-xs font-normal text-slate-500">(empty = PHP's own default)</span></h3>
        <Fields prefix="def-" values={defaults} onChange={(k, v) => setDefaults({ ...defaults, [k]: v })} note={(k) => (policy.limits[k] ? `· limit ${policy.limits[k]}` : "")} />
        <button className="btn" disabled={busy}>{busy ? "Applying…" : "Save server settings"}</button>
      </form>
    </Block>
  );
}

function SiteSettings({ domain, policy, onClose, onSaved }: { domain: Domain; policy: PhpPolicy; onClose: () => void; onSaved: (message: string) => void }) {
  const [values, setValues] = useState<Record<string, string> | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => { api.phpSettings(domain.id).then((r) => setValues(r.settings)).catch((e) => setError(errMsg(e))); }, [domain.id]);
  async function save(e: FormEvent) {
    e.preventDefault(); if (!values) return;
    setError(""); setBusy(true);
    try { await api.savePhpSettings(domain.id, clean(values)); onSaved(`PHP settings of ${domain.name} saved.`); onClose(); }
    catch (err) { setError(errMsg(err)); setBusy(false); }
  }
  return (
    <Modal wide title={`PHP settings: ${domain.name}`} onClose={onClose}>
      <form onSubmit={save} className="space-y-4">
        <p className="text-sm text-slate-500">PHP {domain.php_version}. Empty fields use the server default.</p>
        {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
        {!values && !error && <p className="text-sm text-slate-500">Loading…</p>}
        {values && <Fields prefix="own-" values={values} onChange={(k, v) => setValues({ ...values, [k]: v })}
          note={(k) => [policy.defaults[k] && `· default ${policy.defaults[k]}`, policy.limits[k] && `· max ${policy.limits[k]}`].filter(Boolean).join(" ")} />}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn" disabled={busy || !values}>{busy ? "Saving…" : "Save PHP settings"}</button>
        </div>
      </form>
    </Modal>
  );
}

export default function PhpIni({ me }: { me: User }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [policy, setPolicy] = useState<PhpPolicy | null>(null);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [editing, setEditing] = useState<Domain | null>(null);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const ready = !manager || accountId !== undefined;

  const loadPolicy = useCallback(() => { api.phpPolicy().then(setPolicy).catch((e) => setError(errMsg(e))); }, []);
  useEffect(loadPolicy, [loadPolicy]);
  useEffect(() => {
    if (!ready) return;
    api.domains(accountId).then((r) => setDomains(r.domains.filter((d) => d.type !== "alias" && d.php_version))).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);

  return (
    <div className="space-y-6">
      <PageHead title="PHP INI Settings" />
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {me.role === "admin" && policy && <ServerPolicy policy={policy} onSaved={loadPolicy} />}
      <Block title="Website Settings" text="Upload size, memory and other PHP settings for one website. Empty fields use the server default.">
        {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
        {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
        <div className={panel}>
          <table className="w-full text-sm">
            <thead><tr className="border-b border-slate-200 text-left text-xs text-slate-500 dark:border-slate-700"><th className="p-3">Domain</th><th className="p-3">PHP version</th><th className="p-3 text-right">Actions</th></tr></thead>
            <tbody>
              {domains.map((d) => (
                <tr key={d.id} className="border-b border-slate-200 last:border-0 hover:bg-sky-50 dark:border-slate-700 dark:hover:bg-slate-700">
                  <td className="p-3">{d.name}</td><td className="p-3">PHP {d.php_version}</td>
                  <td className="p-3 text-right"><button className={outline} disabled={!policy} onClick={() => { setNote(""); setEditing(d); }} aria-label={`Manage ${d.name}`}>Manage</button></td>
                </tr>))}
              {domains.length === 0 && <tr><td colSpan={3} className="p-3 text-slate-500">No website with PHP yet. Add a domain first.</td></tr>}
            </tbody>
          </table>
        </div>
        {editing && policy && <SiteSettings key={editing.id} domain={editing} policy={policy} onClose={() => setEditing(null)} onSaved={setNote} />}
      </Block>
    </div>
  );
}
