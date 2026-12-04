// "Add new user": the form on the left, and on the right what is about to be made on the server.
import { FormEvent, Fragment, ReactNode, useEffect, useState } from "react";
import { api, ApiError, Pkg, User } from "../api";
import { generatePassword } from "../components/CreateDatabase";
import { G } from "../components/DbUi";
import { mb, ResellerPkg, resellers } from "../resellerApi";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
const box = "w-full rounded-lg border bg-white px-3.5 py-2.5 text-sm outline-none transition-colors focus:border-sky-600 focus:ring-4 focus:ring-sky-600/15 dark:bg-slate-900";
const edge = (bad?: boolean) => (bad ? "border-orange-500" : "border-slate-300 dark:border-slate-600");
const mini = "rounded-md px-2.5 py-1.5 text-xs font-medium text-sky-800 hover:bg-sky-50 dark:text-sky-300 dark:hover:bg-slate-800";
const roles = [["user", "User", "A hosting account with its own website."], ["reseller", "Reseller", "Sells hosting to their own customers."], ["admin", "Admin", "Full control of the server."]] as const;
const reDomain = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/;
// people paste addresses: keep only the host name
const cleanDomain = (v: string) => v.toLowerCase().replace(/\s/g, "").replace(/^[a-z]+:\/\//, "").replace(/\/.*$/, "");
const amount = (n: number) => (n ? String(n) : "Unlimited");

function Section({ title, text, children }: { title: string; text: string; children: ReactNode }) {
  return (
    <section className="grid grid-cols-1 gap-4 p-5 sm:p-7" aria-label={title}>
      <div><h2 className="text-base font-semibold">{title}</h2><p className="text-sm text-slate-500 dark:text-slate-400">{text}</p></div>
      {children}
    </section>
  );
}

function Field({ id, label, hint, problem, children }: { id: string; label: string; hint?: string; problem?: string; children: ReactNode }) {
  return (
    <div>
      <label className="mb-1.5 block text-sm font-medium" htmlFor={id}>{label}</label>
      {children}
      {problem ? <p id={`${id}-note`} role="alert" className="mt-1.5 text-xs font-medium text-orange-600 dark:text-orange-400">{problem}</p>
        : hint && <p id={`${id}-note`} className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">{hint}</p>}
    </div>
  );
}

// A radio group drawn as tiles, so the limits are visible while choosing.
function Choice({ name, value, chosen, onChoose, title, detail }: { name: string; value: string; chosen: string; onChoose: (v: string) => void; title: string; detail: string }) {
  return (
    <label className="relative block cursor-pointer">
      <input type="radio" className="peer sr-only" name={name} value={value} checked={chosen === value} onChange={() => onChoose(value)} required />
      <span className="block h-full rounded-lg border border-slate-300 p-3.5 pr-9 hover:border-sky-500 peer-checked:border-sky-700 peer-checked:bg-sky-50 peer-checked:ring-1 peer-checked:ring-sky-700 peer-focus-visible:ring-4 peer-focus-visible:ring-sky-600/30 dark:border-slate-600 dark:peer-checked:border-sky-400 dark:peer-checked:bg-sky-950">
        <span className="block text-sm font-semibold">{title}</span>
        <span className="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">{detail}</span>
      </span>
      <span aria-hidden="true" className="absolute right-3.5 top-4 hidden text-sm font-bold text-sky-700 peer-checked:block dark:text-sky-300">✓</span>
    </label>
  );
}

const empty = { username: "", email: "", password: "", role: "user", domain: "", package_id: "", reseller_package_id: "0" };

export default function AddUser({ me, onDone }: { me: User; onDone: (note: string, manage?: number) => void }) {
  const [f, setF] = useState(empty);
  const [show, setShow] = useState(false);
  const [packages, setPackages] = useState<Pkg[] | null>(null);
  const [resellerPkgs, setResellerPkgs] = useState<ResellerPkg[]>([]);
  const [taken, setTaken] = useState<string[]>([]);
  const [usedDomains, setUsedDomains] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof empty, v: string) => setF((x) => ({ ...x, [k]: v }));
  const hosting = f.role === "user";

  useEffect(() => {
    api.packages().then((r) => { setPackages(r.packages); if (r.packages[0]) setF((x) => ({ ...x, package_id: x.package_id || String(r.packages[0].id) })); }).catch((e) => { setPackages([]); setError(errMsg(e)); });
    // an early hint only: a reseller cannot see every name, the server has the last word
    api.accounts().then((r) => setTaken(r.accounts.map((a) => a.username))).catch(() => undefined);
    if (me.role === "admin") resellers.packages().then((r) => setResellerPkgs(r.reseller_packages)).catch(() => undefined);
  }, [me.role]);

  const exists = taken.includes(f.username);
  const used = hosting && usedDomains.includes(f.domain);
  const pkg = packages?.find((p) => String(p.id) === f.package_id);
  const resellerPkg = resellerPkgs.find((p) => String(p.id) === f.reseller_package_id);
  const ready: [string, boolean][] = [
    ["Username", /^[a-z][a-z0-9]{2,23}$/.test(f.username) && !exists],
    ["E-mail", /^[^\s@]+@[^\s@]+$/.test(f.email)],
    ["Password", f.password.length >= 12],
    ...(hosting ? [["Domain", reDomain.test(f.domain) && !used], ["Package", !!pkg]] as [string, boolean][] : []),
  ];
  const left = ready.filter(([, ok]) => !ok).length;

  async function create(customize: boolean, form: HTMLFormElement) {
    if (!form.reportValidity() || exists || used || busy) return;
    setBusy(true); setError("");
    try {
      const r = await api.createAccount({ username: f.username, email: f.email, password: f.password, role: f.role,
        ...(hosting ? { package_id: Number(f.package_id), domain: f.domain } : {}),
        reseller_package_id: f.role === "reseller" && f.reseller_package_id !== "0" ? Number(f.reseller_package_id) : undefined });
      const note = [`Created ${r.account.username}${r.domain ? ` with ${r.domain.name}` : ""}.`, ...(r.warnings ?? [])].join(" ");
      onDone(note, customize ? r.account.id : undefined);
    } catch (e) {
      if (e instanceof ApiError && e.code === "domain_taken") setUsedDomains((d) => [...d, f.domain]);
      else if (e instanceof ApiError && e.code === "conflict") setTaken((t) => [...t, f.username]);
      else setError(errMsg(e));
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Add new user</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">{hosting ? "Create a hosting account and put its first website online." : "Create a panel account."}</p>
      </div>
      <form className="grid grid-cols-1 items-start gap-5 lg:grid-cols-[minmax(0,1fr)_340px]" aria-label="Add new user" onSubmit={(e: FormEvent<HTMLFormElement>) => { e.preventDefault(); create(false, e.currentTarget); }}>
        <div className="divide-y divide-slate-200 rounded-xl border border-slate-200 bg-white dark:divide-slate-700 dark:border-slate-700 dark:bg-slate-800">
          <Section title="Account" text="Who signs in to the panel.">
            {me.role === "admin" && (
              <fieldset>
                <legend className="sr-only">Role</legend>
                <div className="inline-flex rounded-lg bg-slate-100 p-1 dark:bg-slate-900">
                  {roles.map(([value, label]) => (
                    <label key={value} className="cursor-pointer">
                      <input type="radio" className="peer sr-only" name="role" value={value} checked={f.role === value} onChange={() => set("role", value)} />
                      <span className="block rounded-md px-4 py-1.5 text-sm text-slate-600 peer-checked:bg-white peer-checked:font-semibold peer-checked:text-sky-800 peer-checked:shadow-sm peer-focus-visible:ring-4 peer-focus-visible:ring-sky-600/30 dark:text-slate-300 dark:peer-checked:bg-slate-700 dark:peer-checked:text-white">{label}</span>
                    </label>
                  ))}
                </div>
                <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">{roles.find(([v]) => v === f.role)?.[2]}</p>
              </fieldset>
            )}
            <div className="grid gap-4 sm:grid-cols-2">
              <Field id="nu" label="Username" hint="3 to 24 lowercase letters and digits." problem={exists ? "Already Exists" : undefined}>
                <input id="nu" className={`${box} ${edge(exists)}`} value={f.username} onChange={(e) => set("username", e.target.value.toLowerCase())} autoComplete="off"
                  aria-invalid={exists} aria-describedby="nu-note" pattern="[a-z][a-z0-9]{2,23}" title="3-24 lowercase letters/digits, starting with a letter" required />
              </Field>
              <Field id="ne" label="E-mail" hint="Used for account and certificate notices.">
                <input id="ne" className={`${box} ${edge()}`} type="email" value={f.email} onChange={(e) => set("email", e.target.value)} autoComplete="off" aria-describedby="ne-note" required />
              </Field>
            </div>
            <Field id="np" label="Password" hint={f.password.length >= 12 ? "Long enough." : `At least 12 characters${f.password ? `, ${12 - f.password.length} to go` : ""}.`}>
              <div className={`flex items-center gap-1 rounded-lg border bg-white pr-1.5 focus-within:border-sky-600 focus-within:ring-4 focus-within:ring-sky-600/15 dark:bg-slate-900 ${edge()}`}>
                <input id="np" className="min-w-0 flex-1 rounded-lg bg-transparent px-3.5 py-2.5 text-sm outline-none" type={show ? "text" : "password"} autoComplete="new-password" minLength={12} value={f.password} onChange={(e) => set("password", e.target.value)} aria-describedby="np-note" required />
                <button type="button" className={mini} aria-pressed={show} aria-label={show ? "Hide password" : "Show password"} onClick={() => setShow((s) => !s)}><G name="eye" /></button>
                <button type="button" className={`${mini} inline-flex items-center gap-1.5`} onClick={() => { set("password", generatePassword()); setShow(true); }}><G name="swap" />Generate</button>
              </div>
            </Field>
          </Section>

          {hosting && (
            <Section title="Website" text="The account's primary domain.">
              <Field id="nd" label="Domain" hint="Point its DNS at this server to make the site reachable." problem={used ? "This domain is already in use on the server." : undefined}>
                <div className={`flex items-stretch overflow-hidden rounded-lg border bg-white focus-within:border-sky-600 focus-within:ring-4 focus-within:ring-sky-600/15 dark:bg-slate-900 ${edge(used)}`}>
                  <span aria-hidden="true" className="flex items-center border-r border-slate-200 bg-slate-50 px-3 text-sm text-slate-500 dark:border-slate-700 dark:bg-slate-800">https://</span>
                  <input id="nd" className="min-w-0 flex-1 bg-transparent px-3 py-2.5 text-sm outline-none" value={f.domain} onChange={(e) => set("domain", cleanDomain(e.target.value))} placeholder="example.com" autoComplete="off" spellCheck={false}
                    aria-invalid={used} aria-describedby="nd-note" pattern="([a-z0-9\-]+\.)+[a-z0-9\-]{2,}" title="A domain name such as example.com" required />
                </div>
              </Field>
            </Section>
          )}

          {hosting && (
            <Section title="Hosting package" text="Sets the limits of this account.">
              {packages === null ? <p className="text-sm text-slate-500">Loading packages…</p>
                : packages.length === 0 ? <p role="alert" className="text-sm text-orange-600 dark:text-orange-400">There are no hosting packages yet. Create one under Packages first.</p>
                  : <div role="radiogroup" aria-label="Hosting package" className="grid max-h-72 gap-3 overflow-y-auto p-1 sm:grid-cols-2 xl:grid-cols-3">
                    {packages.map((p) => <Choice key={p.id} name="package" value={String(p.id)} chosen={f.package_id} onChoose={(v) => set("package_id", v)} title={p.name} detail={`${mb(p.disk_mb)} disk, ${mb(p.bandwidth_mb)} bandwidth`} />)}
                  </div>}
            </Section>
          )}

          {f.role === "reseller" && (
            <Section title="Reseller package" text="Sets how much this reseller can hand out.">
              <div role="radiogroup" aria-label="Reseller package" className="grid gap-3 p-1 sm:grid-cols-2 xl:grid-cols-3">
                <Choice name="rpkg" value="0" chosen={f.reseller_package_id} onChoose={(v) => set("reseller_package_id", v)} title="No package" detail="No limits" />
                {resellerPkgs.map((p) => <Choice key={p.id} name="rpkg" value={String(p.id)} chosen={f.reseller_package_id} onChoose={(v) => set("reseller_package_id", v)} title={p.name} detail={`${amount(p.max_accounts)} accounts, ${mb(p.max_disk_mb)} disk`} />)}
              </div>
            </Section>
          )}
        </div>

        <aside className="space-y-4 rounded-xl bg-sky-950 p-5 text-sky-50 lg:sticky lg:top-4" aria-label="Summary">
          {hosting ? (
            <div>
              <div className="flex items-center gap-2 rounded-lg bg-white/10 px-3 py-2.5 text-sm">
                <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${reDomain.test(f.domain) && !used ? "bg-emerald-400" : "bg-white/25"}`} />
                <span className="break-all">https://{f.domain || "your-domain.com"}</span>
              </div>
              {/* wrap the path after a slash rather than inside a name */}
              <p className="mt-2 break-words text-xs text-sky-200/80">Files go in {["home", f.username || "username", "domains", f.domain || "your-domain.com", "public_html"].map((part, i) => <Fragment key={i}>/<wbr />{part}</Fragment>)}</p>
            </div>
          ) : <p className="text-lg font-semibold">{f.username || "New account"}<span className="block text-sm font-normal text-sky-200/80">{roles.find(([v]) => v === f.role)?.[1]} account</span></p>}

          {hosting && pkg && (
            <dl className="grid grid-cols-2 gap-x-3 gap-y-3 border-t border-white/10 pt-4 text-sm">
              {([["Disk", mb(pkg.disk_mb)], ["Bandwidth", mb(pkg.bandwidth_mb)], ["Memory", mb(pkg.memory_mb)], ["Domains", amount(pkg.max_domains)], ["Databases", amount(pkg.max_databases)], ["FTP accounts", amount(pkg.max_ftp)]] as const).map(([k, v]) => (
                <div key={k}><dt className="text-xs text-sky-200/70">{k}</dt><dd className="font-medium">{v}</dd></div>
              ))}
            </dl>
          )}
          {f.role === "reseller" && <p className="border-t border-white/10 pt-4 text-sm">{resellerPkg ? `${resellerPkg.name}: ${amount(resellerPkg.max_accounts)} accounts, ${mb(resellerPkg.max_disk_mb)} disk, ${mb(resellerPkg.max_bandwidth_mb)} bandwidth` : "No reseller package: no limits."}</p>}

          <ul className="space-y-1.5 border-t border-white/10 pt-4 text-sm">
            {ready.map(([label, ok]) => (
              <li key={label} className={`flex items-center gap-2.5 ${ok ? "" : "text-sky-200/60"}`}>
                <span aria-hidden="true" className={`h-2 w-2 rounded-full ${ok ? "bg-emerald-400" : "bg-white/25"}`} />{label}<span className="sr-only">{ok ? " ready" : " missing"}</span>
              </li>
            ))}
          </ul>

          {error && <p role="alert" className="rounded-lg bg-red-500/20 p-3 text-sm text-red-100">{error}</p>}
          <div className="space-y-2">
            <button className="w-full rounded-lg bg-white px-4 py-2.5 text-sm font-semibold text-sky-950 hover:bg-sky-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white disabled:opacity-50" disabled={busy || exists || used}>{busy ? "Creating…" : "Create user"}</button>
            <button type="button" className="w-full rounded-lg border border-white/25 px-4 py-2.5 text-sm hover:bg-white/10 disabled:opacity-50" disabled={busy || exists || used} onClick={(e) => create(true, e.currentTarget.form!)}>Create and customize</button>
            <p className="text-center text-xs text-sky-200/70" aria-live="polite">{left ? `${left} ${left === 1 ? "detail" : "details"} still needed` : "Ready to create"}</p>
          </div>
        </aside>
      </form>
    </div>
  );
}
