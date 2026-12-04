// "Add new user": one full-width form that makes the account and, optionally, its primary domain.
import { FormEvent, ReactNode, useEffect, useState } from "react";
import { api, ApiError, Pkg, User } from "../api";
import { generatePassword } from "../components/CreateDatabase";
import { G, PageHead } from "../components/DbUi";
import { ResellerPkg, resellers } from "../resellerApi";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
const big = "input !rounded !py-2.5";
const side = "shrink-0 border border-slate-300 bg-white px-4 text-sky-800 hover:bg-sky-50 dark:border-slate-600 dark:bg-slate-900 dark:text-sky-300";

function Field({ id, label, problem, children }: { id: string; label: string; problem?: string; children: ReactNode }) {
  return (
    <div>
      <label className="mb-1.5 block" htmlFor={id}>{label}</label>
      {children}
      {problem && <p id={`${id}-problem`} role="alert" className="mt-1 text-xs text-orange-600 dark:text-orange-400">{problem}</p>}
    </div>
  );
}

const empty = { username: "", email: "", password: "", role: "user", domain: "", package_id: "", reseller_package_id: "" };

export default function AddUser({ me, onDone }: { me: User; onDone: (note: string, manage?: number) => void }) {
  const [f, setF] = useState(empty);
  const [show, setShow] = useState(false);
  const [packages, setPackages] = useState<Pkg[]>([]);
  const [resellerPkgs, setResellerPkgs] = useState<ResellerPkg[]>([]);
  const [taken, setTaken] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof empty, v: string) => setF((x) => ({ ...x, [k]: v }));
  const hosting = f.role === "user";

  useEffect(() => {
    api.packages().then((r) => { setPackages(r.packages); if (r.packages[0]) setF((x) => ({ ...x, package_id: x.package_id || String(r.packages[0].id) })); }).catch((e) => setError(errMsg(e)));
    // an early hint only: a reseller cannot see every name, the server has the last word
    api.accounts().then((r) => setTaken(r.accounts.map((a) => a.username))).catch(() => undefined);
    if (me.role === "admin") resellers.packages().then((r) => setResellerPkgs(r.reseller_packages)).catch(() => undefined);
  }, [me.role]);

  const exists = taken.includes(f.username);

  async function create(customize: boolean, form: HTMLFormElement) {
    if (!form.reportValidity() || exists || busy) return;
    setBusy(true); setError("");
    let account: User;
    const notes: string[] = [];
    try {
      const r = await api.createAccount({ username: f.username, email: f.email, password: f.password, role: f.role,
        package_id: hosting ? Number(f.package_id) : undefined,
        reseller_package_id: f.role === "reseller" && f.reseller_package_id ? Number(f.reseller_package_id) : undefined });
      account = r.account;
      notes.push(`Created ${account.username}.`, ...(r.warnings ?? []));
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) setTaken((t) => [...t, f.username]);
      else setError(errMsg(e));
      setBusy(false);
      return;
    }
    // the account exists from here on: a domain problem is reported with it, never by retrying
    const domain = f.domain.trim();
    if (hosting && domain) {
      try {
        const r = await api.createDomain({ name: domain, type: "primary" }, account.id);
        notes.push(`Added the domain ${r.domain.name}.`, ...(r.warnings ?? []));
      } catch (e) { notes.push(`The domain ${domain} was NOT added: ${errMsg(e)}. Add it under Manage > Domains.`); }
    }
    onDone(notes.join(" "), customize ? account.id : undefined);
  }

  return (
    <div className="space-y-4">
      <PageHead title="Add new user" />
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      <form className="space-y-3" aria-label="Add new user" onSubmit={(e: FormEvent<HTMLFormElement>) => { e.preventDefault(); create(false, e.currentTarget); }}>
        <Field id="nu" label="Username" problem={exists ? "Already Exists" : undefined}>
          <input id="nu" className={`${big} ${exists ? "!border-orange-500" : ""}`} value={f.username} onChange={(e) => set("username", e.target.value.toLowerCase())} autoComplete="off"
            aria-invalid={exists} aria-describedby={exists ? "nu-problem" : undefined} pattern="[a-z][a-z0-9]{2,23}" title="3-24 lowercase letters/digits, starting with a letter" required />
        </Field>
        <Field id="ne" label="Email"><input id="ne" className={big} type="email" value={f.email} onChange={(e) => set("email", e.target.value)} autoComplete="off" required /></Field>
        <Field id="np" label="Password">
          <div className="flex">
            <button type="button" className={`${side} rounded-l border-r-0`} title="Generate a password" aria-label="Generate a password" onClick={() => { set("password", generatePassword()); setShow(true); }}><G name="swap" /></button>
            <input id="np" className="input !rounded-none !py-2.5" type={show ? "text" : "password"} autoComplete="new-password" minLength={12} placeholder="At least 12 characters" value={f.password} onChange={(e) => set("password", e.target.value)} required />
            <button type="button" className={`${side} rounded-r border-l-0`} aria-label={show ? "Hide password" : "Show password"} aria-pressed={show} onClick={() => setShow((s) => !s)}><G name="eye" /></button>
          </div>
        </Field>
        {me.role === "admin" && (
          <Field id="nr" label="Role"><select id="nr" className={big} value={f.role} onChange={(e) => set("role", e.target.value)}><option value="user">User</option><option value="reseller">Reseller</option><option value="admin">Admin</option></select></Field>
        )}
        {hosting && <>
          <Field id="nd" label="Domain"><input id="nd" className={big} value={f.domain} onChange={(e) => set("domain", e.target.value)} placeholder="example.com (optional)" autoComplete="off" pattern="\s*([A-Za-z0-9\-]+\.)+[A-Za-z0-9\-]{2,}\s*" title="A domain name such as example.com" /></Field>
          <Field id="npk" label="Package" problem={packages.length === 0 ? "Create a hosting package first." : undefined}>
            <select id="npk" className={big} value={f.package_id} onChange={(e) => set("package_id", e.target.value)} required>
              <option value="">Select…</option>{packages.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
          </Field>
        </>}
        {f.role === "reseller" && (
          <Field id="nrp" label="Reseller package"><select id="nrp" className={big} value={f.reseller_package_id} onChange={(e) => set("reseller_package_id", e.target.value)}>
            <option value="">None (no limits)</option>{resellerPkgs.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></Field>
        )}
        <div className="flex flex-wrap items-center justify-end gap-6 pt-3">
          <button type="button" className="text-sm text-sky-700 hover:underline disabled:opacity-50 dark:text-sky-300" disabled={busy || exists} onClick={(e) => create(true, e.currentTarget.form!)}>Create and customize</button>
          <button className="btn !px-5 !py-2.5 uppercase" disabled={busy || exists}>{busy ? "Creating…" : "Create"}</button>
        </div>
      </form>
    </div>
  );
}
