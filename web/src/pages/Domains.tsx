import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { api, Domain, ProtectedDir, Redirect, User } from "../api";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";
import { DomainFocus } from "../nav";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

function CertBadge({ d }: { d: Domain }) {
  if (!d.certificate) return <span className="text-slate-500">none</span>;
  const label = d.certificate.type === "letsencrypt" ? "Let's Encrypt" : d.certificate.type === "custom" ? "Custom" : "Self-signed";
  const tone = d.certificate.type === "selfsigned" ? "text-amber-600 dark:text-amber-400" : "text-green-600 dark:text-green-400";
  return <span className={tone} title={`expires ${d.certificate.not_after}`}>{label}</span>;
}

export default function Domains({ me, focus }: { me: User; focus?: DomainFocus }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [versions, setVersions] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [selected, setSelected] = useState<number | null>(focus?.domainId ?? null);
  const [form, setForm] = useState({ name: "", type: focus?.add ?? "primary", parent_id: "", php_version: "" });
  const ready = !manager || accountId !== undefined;

  const load = useCallback(() => {
    if (!ready) return;
    api.domains(accountId).then((r) => setDomains(r.domains)).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);
  useEffect(load, [load]);
  useEffect(() => { api.phpVersions().then((r) => setVersions(r.versions)).catch(() => undefined); }, []);

  // An account has exactly one primary domain, so once it exists further sites are addon domains.
  const hasPrimary = domains.some((d) => d.type === "primary");
  useEffect(() => { if (hasPrimary) setForm((f) => (f.type === "primary" ? { ...f, type: "addon" } : f)); }, [hasPrimary, form.type]);

  const parentName = domains.find((d) => String(d.id) === form.parent_id)?.name;
  const suffix = form.type === "subdomain" ? "." + (parentName ?? "…") : "";
  const fullName = () => {
    const typed = form.name.trim().toLowerCase().replace(/\.$/, "");
    if (form.type !== "subdomain" || !parentName || typed.endsWith("." + parentName)) return typed;
    return `${typed}.${parentName}`;
  };

  async function create(e: FormEvent) {
    e.preventDefault(); setError(""); setNote("");
    try {
      const body: { name: string; type: string; parent_id?: number; php_version?: string } = { name: fullName(), type: form.type };
      if (form.parent_id) body.parent_id = Number(form.parent_id);
      if (form.php_version) body.php_version = form.php_version;
      const r = await api.createDomain(body, accountId);
      setNote(`Added ${r.domain.name}.` + (r.warnings?.length ? ` ${r.warnings.join(" ")}` : ""));
      setForm({ ...form, name: "" }); load();
    } catch (err) {
      const m = errMsg(err);
      setError(m.includes("your package allows") ? `${m}. An administrator can raise this limit under Hosting Packages.` : m);
    }
  }

  const parents = domains.filter((d) => d.type === "primary" || d.type === "addon" || (form.type === "alias" && d.type === "subdomain"));
  const current = domains.find((d) => d.id === selected) ?? null;
  const firstParent = parents[0]?.id;
  useEffect(() => {
    if ((form.type === "subdomain" || form.type === "alias") && !form.parent_id && firstParent) setForm((f) => ({ ...f, parent_id: String(firstParent) }));
  }, [form.type, form.parent_id, firstParent]);

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}

      <form onSubmit={create} className="card grid gap-3 sm:grid-cols-2 lg:grid-cols-5" aria-label="Add domain">
        <h2 className="text-lg font-semibold sm:col-span-2 lg:col-span-5">Add a domain</h2>
        <div className="lg:col-span-2"><label className="label" htmlFor="dn">{form.type === "subdomain" ? "Subdomain name" : "Domain name"}</label>
          <div className="flex items-center gap-1">
            <input id="dn" className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder={form.type === "subdomain" ? "blog" : "example.com"} required />
            {suffix && <span className="whitespace-nowrap text-sm text-slate-500">{suffix}</span>}
          </div>
          {form.type === "subdomain" && parentName && form.name.trim() && <p className="mt-0.5 text-xs text-slate-500">Will create <code>{fullName()}</code></p>}</div>
        <div><label className="label" htmlFor="dt">Type</label>
          <select id="dt" className="input" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value, parent_id: "" })}>
            <option value="primary" disabled={hasPrimary}>Primary domain{hasPrimary ? " (already added)" : ""}</option><option value="addon">Addon domain</option>
            <option value="subdomain">Subdomain</option><option value="alias">Alias (parked)</option></select></div>
        {(form.type === "subdomain" || form.type === "alias") && (
          <div><label className="label" htmlFor="dp">{form.type === "alias" ? "Points to" : "Under"}</label>
            <select id="dp" className="input" value={form.parent_id} onChange={(e) => setForm({ ...form, parent_id: e.target.value })} required>
              <option value="">Select…</option>{parents.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></div>
        )}
        {form.type !== "alias" && (
          <div><label className="label" htmlFor="dv">PHP</label>
            <select id="dv" className="input" value={form.php_version} onChange={(e) => setForm({ ...form, php_version: e.target.value })}>
              <option value="">Default</option><option value="none">None (static)</option>{versions.map((v) => <option key={v} value={v}>PHP {v}</option>)}</select></div>
        )}
        <div className="flex items-end"><button className="btn" disabled={!ready}>Add</button></div>
      </form>

      <div className="card overflow-x-auto p-0">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="p-3">Domain</th><th className="p-3">Type</th><th className="p-3">PHP</th><th className="p-3">HTTPS</th><th className="p-3">Status</th><th className="p-3" /></tr></thead>
          <tbody>
            {domains.map((d) => (
              <tr key={d.id} className="border-t border-slate-200 dark:border-slate-700">
                <td className="p-3 font-medium">{d.name}{d.aliases.length > 0 && <span className="ml-2 text-xs text-slate-400">+{d.aliases.length} alias</span>}</td>
                <td className="p-3">{d.type}</td>
                <td className="p-3">{d.type === "alias" ? "—" : d.php_version ?? "static"}</td>
                <td className="p-3">{d.type === "alias" ? "—" : <CertBadge d={d} />}</td>
                <td className="p-3"><span className={d.status === "active" ? "text-green-600 dark:text-green-400" : d.status === "error" ? "text-red-600 dark:text-red-400" : "text-amber-600"} title={d.status_detail ?? ""}>{d.status}</span></td>
                <td className="p-3 text-right"><button className="btn-ghost" onClick={() => setSelected(selected === d.id ? null : d.id)}>{selected === d.id ? "Close" : "Manage"}</button></td>
              </tr>
            ))}
            {domains.length === 0 && <tr><td className="p-3 text-slate-500" colSpan={6}>No domains yet.</td></tr>}
          </tbody>
        </table>
      </div>

      {current && <Manage key={current.id} initialTab={focus?.tab} d={current} versions={versions} onChanged={load} onClosed={() => setSelected(null)} />}
    </div>
  );
}

type Tab = "settings" | "ssl" | "redirects" | "php" | "errors" | "protect";

function Manage({ d, versions, onChanged, onClosed, initialTab }: { d: Domain; versions: string[]; onChanged: () => void; onClosed: () => void; initialTab?: Tab }) {
  const [tab, setTab] = useState<Tab>(initialTab ?? "settings");
  const box = useRef<HTMLElement>(null);
  useEffect(() => { if (initialTab) box.current?.scrollIntoView({ block: "start" }); }, [initialTab]);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const run = async (fn: () => Promise<unknown>, ok?: string) => {
    setError(""); setNote("");
    try { await fn(); if (ok) setNote(ok); onChanged(); } catch (e) { setError(errMsg(e)); }
  };
  const isAlias = d.type === "alias";
  const tabs: [Tab, string][] = isAlias ? [] : [["settings", "Settings"], ["ssl", "SSL/TLS"], ["redirects", "Redirects"], ["php", "PHP settings"], ["errors", "Error pages"], ["protect", "Password protection"]];

  async function remove() {
    if (!window.confirm(`Remove ${d.name}? Its website configuration is deleted${d.type === "primary" || d.type === "addon" ? " together with its subdomains" : ""}. Files are kept.`)) return;
    await run(async () => { await api.deleteDomain(d.id); onClosed(); });
  }

  return (
    <section ref={box} className="card space-y-4" aria-label={`Manage ${d.name}`}>
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-lg font-semibold">{d.name}</h2>
        <span className="text-sm text-slate-500">docroot ~/{d.docroot}</span>
        <div className="ml-auto flex gap-2">
          {!isAlias && <button className="btn-ghost" onClick={() => run(() => api.syncDomain(d.id), "Configuration re-applied.")}>Re-apply</button>}
          {!isAlias && <button className="btn-ghost" onClick={() => run(() => api.fixPermissions(d.id), "Web-server read access repaired.")} title="Use after moving files into the document root">Fix permissions</button>}
          <button className="btn-danger" onClick={remove}>Remove</button>
        </div>
      </div>
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      {d.status === "error" && d.status_detail && <p className="rounded border border-red-300 bg-red-50 p-2 text-sm text-red-700 dark:border-red-700 dark:bg-red-950 dark:text-red-300">Last apply failed: {d.status_detail}</p>}
      {isAlias ? <p className="text-sm text-slate-500">Alias domains serve the same website as their target; configure the target domain.</p> : (
        <>
          <nav className="flex flex-wrap gap-1" aria-label="Domain settings">
            {tabs.map(([id, label]) => (
              <button key={id} onClick={() => setTab(id)} aria-current={tab === id ? "page" : undefined}
                className={`rounded-md px-3 py-1.5 text-sm ${tab === id ? "bg-sky-600 text-white" : "hover:bg-slate-100 dark:hover:bg-slate-700"}`}>{label}</button>
            ))}
          </nav>
          {tab === "settings" && <Settings d={d} versions={versions} run={run} />}
          {tab === "ssl" && <Ssl d={d} run={run} />}
          {tab === "redirects" && <Redirects d={d} run={run} />}
          {tab === "php" && <PhpSettings d={d} run={run} />}
          {tab === "errors" && <ErrorPages d={d} run={run} />}
          {tab === "protect" && <Protect d={d} run={run} />}
        </>
      )}
    </section>
  );
}

type Run = (fn: () => Promise<unknown>, ok?: string) => Promise<void>;

function Settings({ d, versions, run }: { d: Domain; versions: string[]; run: Run }) {
  const [docroot, setDocroot] = useState(d.docroot);
  const hot = d.hotlink_allowed ? (JSON.parse(d.hotlink_allowed) as string[]) : [];
  const [allowed, setAllowed] = useState(hot.join(", "));
  const [exts, setExts] = useState(d.hotlink_extensions);
  const patch = (b: Record<string, unknown>, ok: string) => run(() => api.patchDomain(d.id, b), ok);
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <div className="space-y-3">
        <div><label className="label" htmlFor="sv">PHP version</label>
          <select id="sv" className="input" value={d.php_version ?? "none"} onChange={(e) => patch({ php_version: e.target.value }, "PHP version changed.")}>
            <option value="none">None (static site)</option>{versions.map((v) => <option key={v} value={v}>PHP {v}</option>)}</select></div>
        <div><label className="label" htmlFor="sw">www handling</label>
          <select id="sw" className="input" value={d.www_mode} disabled={d.type === "subdomain"} onChange={(e) => patch({ www_mode: e.target.value }, "Saved.")}>
            <option value="none">Serve both www and non-www</option><option value="add_www">Redirect to www.</option><option value="strip_www">Redirect www. to the bare domain</option></select></div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={d.force_https} disabled={!d.certificate} onChange={(e) => patch({ force_https: e.target.checked }, e.target.checked ? "HTTPS is now enforced." : "HTTPS no longer enforced.")} />
          Force HTTPS {!d.certificate && <span className="text-slate-400">(needs a certificate)</span>}
        </label>
        <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); patch({ docroot }, "Document root changed."); }}>
          <div className="flex-1"><label className="label" htmlFor="sd">Document root (relative to your home)</label>
            <input id="sd" className="input" value={docroot} onChange={(e) => setDocroot(e.target.value)} pattern="[A-Za-z0-9._/\-]+" required /></div>
          <div className="flex items-end"><button className="btn-ghost">Change</button></div>
        </form>
      </div>
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); patch({ hotlink_allowed: allowed.split(",").map((s) => s.trim()).filter(Boolean), hotlink_extensions: exts.split(",").map((s) => s.trim()).filter(Boolean), hotlink_enabled: true }, "Hotlink protection saved."); }}>
        <h3 className="font-medium">Hotlink protection</h3>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={d.hotlink_enabled} onChange={(e) => patch({ hotlink_enabled: e.target.checked }, e.target.checked ? "Hotlink protection on." : "Hotlink protection off.")} /> Block other sites from embedding my files</label>
        <div><label className="label" htmlFor="ha">Allowed referrer sites (comma separated)</label><input id="ha" className="input" value={allowed} onChange={(e) => setAllowed(e.target.value)} placeholder="partner.com, cdn.example.net" /></div>
        <div><label className="label" htmlFor="he">Protected extensions</label><input id="he" className="input" value={exts} onChange={(e) => setExts(e.target.value)} /></div>
        <button className="btn-ghost">Save hotlink settings</button>
      </form>
    </div>
  );
}

function Ssl({ d, run }: { d: Domain; run: Run }) {
  const [cert, setCert] = useState("");
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const c = d.certificate;
  const act = async (fn: () => Promise<unknown>, ok: string) => { setBusy(true); try { await run(fn, ok); } finally { setBusy(false); } };
  return (
    <div className="space-y-4">
      <div className="rounded border border-slate-200 p-3 text-sm dark:border-slate-700">
        {c ? (<>
          <p><b>{c.type === "letsencrypt" ? "Let's Encrypt" : c.type === "custom" ? "Custom certificate" : "Self-signed certificate"}</b> — valid until {new Date(c.not_after).toLocaleString()}</p>
          <p className="text-slate-500">Covers: {c.sans.join(", ")}</p>
          {c.type === "selfsigned" && <p className="text-amber-600 dark:text-amber-400">Browsers will warn visitors. Issue a Let's Encrypt certificate once the domain's DNS points to this server.</p>}
          {c.last_error && <p className="text-red-600 dark:text-red-400">Last renewal problem: {c.last_error}</p>}
          {c.type === "letsencrypt" && <label className="mt-2 flex items-center gap-2"><input type="checkbox" checked={c.auto_renew} onChange={(e) => run(() => api.setAutoRenew(d.id, e.target.checked))} /> Renew automatically</label>}
        </>) : <p>No certificate: the site is served over HTTP only.</p>}
      </div>
      <div className="flex flex-wrap gap-2">
        <button className="btn" disabled={busy || d.status !== "active"} onClick={() => act(() => api.issueCert(d.id), "Certificate issued and installed.")}>{busy ? "Working… (can take ~30 s)" : "Issue Let's Encrypt certificate"}</button>
        <button className="btn-ghost" disabled={busy} onClick={() => act(() => api.selfSignedCert(d.id), "Self-signed certificate installed.")}>Generate self-signed</button>
        {c && <button className="btn-danger" disabled={busy} onClick={() => window.confirm("Remove HTTPS from this domain?") && act(() => api.deleteCert(d.id), "HTTPS removed.")}>Remove certificate</button>}
      </div>
      <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); act(() => api.uploadCert(d.id, cert, key), "Custom certificate installed.").then(() => { setCert(""); setKey(""); }); }}>
        <h3 className="font-medium">Upload your own certificate</h3>
        <div className="grid gap-2 md:grid-cols-2">
          <div><label className="label" htmlFor="uc">Certificate chain (PEM)</label><textarea id="uc" className="input font-mono text-xs" rows={6} value={cert} onChange={(e) => setCert(e.target.value)} required /></div>
          <div><label className="label" htmlFor="uk">Private key (PEM)</label><textarea id="uk" className="input font-mono text-xs" rows={6} value={key} onChange={(e) => setKey(e.target.value)} required /></div>
        </div>
        <button className="btn-ghost" disabled={busy}>Install certificate</button>
      </form>
    </div>
  );
}

function useList<T>(fetcher: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null);
  const reload = useCallback(() => { fetcher().then(setData).catch(() => undefined); }, [fetcher]);
  useEffect(reload, [reload]);
  return [data, reload] as const;
}

function Redirects({ d, run }: { d: Domain; run: Run }) {
  const fetcher = useCallback(() => api.redirects(d.id), [d.id]);
  const [data, reload] = useList(fetcher);
  const [f, setF] = useState({ path: "/", target: "", code: 301, keep_path: false });
  const act = (fn: () => Promise<unknown>) => run(fn).then(reload);
  return (
    <div className="space-y-3">
      <form className="grid gap-2 md:grid-cols-5" onSubmit={(e) => { e.preventDefault(); act(() => api.addRedirect(d.id, f)).then(() => setF({ ...f, target: "" })); }}>
        <div><label className="label" htmlFor="rp">From path ( / = whole site)</label><input id="rp" className="input" value={f.path} onChange={(e) => setF({ ...f, path: e.target.value })} required /></div>
        <div className="md:col-span-2"><label className="label" htmlFor="rt">To (https://…)</label><input id="rt" className="input" value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })} required /></div>
        <div><label className="label" htmlFor="rc">Type</label><select id="rc" className="input" value={f.code} onChange={(e) => setF({ ...f, code: Number(e.target.value) })}><option value={301}>301 permanent</option><option value={302}>302 temporary</option><option value={307}>307</option><option value={308}>308</option></select></div>
        <div className="flex items-end gap-2"><label className="flex items-center gap-1 text-xs"><input type="checkbox" checked={f.keep_path} onChange={(e) => setF({ ...f, keep_path: e.target.checked })} />keep URI</label><button className="btn">Add</button></div>
      </form>
      <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-700">
        {(data?.redirects ?? []).map((r: Redirect) => (
          <li key={r.id} className="flex items-center gap-2 py-2"><code>{r.source_path}</code> → <code className="break-all">{r.target_url}</code><span className="text-slate-400">({r.code}{r.keep_path ? ", keeps URI" : ""})</span>
            <button className="btn-ghost ml-auto" onClick={() => act(() => api.deleteRedirect(d.id, r.id))}>Delete</button></li>
        ))}
        {data && data.redirects.length === 0 && <li className="py-2 text-slate-500">No redirects.</li>}
      </ul>
    </div>
  );
}

function PhpSettings({ d, run }: { d: Domain; run: Run }) {
  const fetcher = useCallback(() => api.phpSettings(d.id), [d.id]);
  const [data] = useList(fetcher);
  const [vals, setVals] = useState<Record<string, string>>({});
  useEffect(() => { if (data) setVals(data.settings); }, [data]);
  if (!d.php_version) return <p className="text-sm text-slate-500">This site is static. Choose a PHP version in Settings first.</p>;
  if (!data) return null;
  return (
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); const clean = Object.fromEntries(Object.entries(vals).filter(([, v]) => v.trim() !== "")); run(() => api.savePhpSettings(d.id, clean), "PHP settings saved."); }}>
      <p className="text-sm text-slate-500">Leave a field empty to use the server default.</p>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {data.editable.map((k) => (
          <div key={k}><label className="label" htmlFor={"p-" + k}>{k}</label>
            <input id={"p-" + k} className="input font-mono" value={vals[k] ?? ""} onChange={(e) => setVals({ ...vals, [k]: e.target.value })} /></div>
        ))}
      </div>
      <button className="btn">Save PHP settings</button>
    </form>
  );
}

function ErrorPages({ d, run }: { d: Domain; run: Run }) {
  const fetcher = useCallback(() => api.errorPages(d.id), [d.id]);
  const [data, reload] = useList(fetcher);
  const [code, setCode] = useState(404);
  const [path, setPath] = useState("errors/404.html");
  const act = (fn: () => Promise<unknown>) => run(fn).then(reload);
  return (
    <div className="space-y-3">
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); act(() => api.setErrorPage(d.id, code, path)); }}>
        <div><label className="label" htmlFor="ec">Status code</label><select id="ec" className="input" value={code} onChange={(e) => setCode(Number(e.target.value))}>{[400, 401, 403, 404, 500, 502, 503].map((c) => <option key={c}>{c}</option>)}</select></div>
        <div className="flex-1"><label className="label" htmlFor="ep">Page (relative to the document root)</label><input id="ep" className="input" value={path} onChange={(e) => setPath(e.target.value)} required /></div>
        <button className="btn">Set</button>
      </form>
      <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-700">
        {(data?.error_pages ?? []).map((e) => (
          <li key={e.code} className="flex items-center gap-2 py-2"><b>{e.code}</b> → <code>{e.path}</code><button className="btn-ghost ml-auto" onClick={() => act(() => api.deleteErrorPage(d.id, e.code))}>Remove</button></li>
        ))}
        {data && data.error_pages.length === 0 && <li className="py-2 text-slate-500">Default error pages are used.</li>}
      </ul>
    </div>
  );
}

function Protect({ d, run }: { d: Domain; run: Run }) {
  const fetcher = useCallback(() => api.protectedDirs(d.id), [d.id]);
  const [data, reload] = useList(fetcher);
  const [f, setF] = useState({ path: "", realm: "Restricted" });
  const [u, setU] = useState<Record<number, { username: string; password: string }>>({});
  const act = (fn: () => Promise<unknown>) => run(fn).then(reload);
  return (
    <div className="space-y-4">
      <form className="grid gap-2 md:grid-cols-4" onSubmit={(e) => { e.preventDefault(); act(() => api.addProtectedDir(d.id, f.path, f.realm)).then(() => setF({ ...f, path: "" })); }}>
        <div className="md:col-span-2"><label className="label" htmlFor="pp">Directory (relative to the document root)</label><input id="pp" className="input" value={f.path} onChange={(e) => setF({ ...f, path: e.target.value })} placeholder="admin" required /></div>
        <div><label className="label" htmlFor="pr">Prompt text</label><input id="pr" className="input" value={f.realm} onChange={(e) => setF({ ...f, realm: e.target.value })} /></div>
        <div className="flex items-end"><button className="btn">Protect directory</button></div>
      </form>
      {(data?.protected_dirs ?? []).map((p: ProtectedDir) => (
        <div key={p.id} className="rounded border border-slate-200 p-3 dark:border-slate-700">
          <div className="flex items-center gap-2"><b>/{p.path}/</b><span className="text-sm text-slate-500">"{p.realm}"</span>
            <button className="btn-danger ml-auto" onClick={() => act(() => api.deleteProtectedDir(d.id, p.id))}>Remove protection</button></div>
          <ul className="my-2 text-sm">{p.users.map((x) => <li key={x.id} className="flex items-center gap-2 py-1">{x.username}<button className="btn-ghost ml-auto" onClick={() => act(() => api.deleteProtectedUser(d.id, p.id, x.id))}>Remove</button></li>)}
            {p.users.length === 0 && <li className="text-amber-600">No users yet: nobody can enter.</li>}</ul>
          <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); const v = u[p.id]; if (v) act(() => api.addProtectedUser(d.id, p.id, v.username, v.password)).then(() => setU({ ...u, [p.id]: { username: "", password: "" } })); }}>
            <div><label className="label" htmlFor={"pu" + p.id}>User</label><input id={"pu" + p.id} className="input" value={u[p.id]?.username ?? ""} onChange={(e) => setU({ ...u, [p.id]: { username: e.target.value, password: u[p.id]?.password ?? "" } })} required /></div>
            <div><label className="label" htmlFor={"pw" + p.id}>Password (min 8)</label><input id={"pw" + p.id} className="input" type="password" autoComplete="new-password" minLength={8} value={u[p.id]?.password ?? ""} onChange={(e) => setU({ ...u, [p.id]: { username: u[p.id]?.username ?? "", password: e.target.value } })} required /></div>
            <button className="btn-ghost">Add / update user</button>
          </form>
        </div>
      ))}
    </div>
  );
}
