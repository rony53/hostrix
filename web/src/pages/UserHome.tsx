import { useEffect, useState } from "react";
import { api, Domain, fmtBytes, PlanLimits, User } from "../api";
import { api4 } from "../api4";
import { access } from "../apiAccess";
import { Row, SearchBox, SideCard, SideRow, TileSections } from "../components/Dash";
import { DomainFocus, matches, Page, sectionsFor, Tile } from "../nav";
import { openPhpMyAdmin } from "../pma";

interface Data { plan?: PlanLimits; disk?: number; bandwidth?: { bytes: number; limit_mb: number }; domains: Domain[]; databases?: number; ftp?: number }

// Each request is independent: a row is left out if its own data cannot be read.
async function load(id: number): Promise<Data> {
  const ok = <T,>(p: Promise<T>) => p.catch(() => undefined);
  const month = new Date().toISOString().slice(0, 7); // traffic is counted per month in UTC
  const [me, disk, traffic, dom, db, ftp] = await Promise.all([ok(api.me()), ok(api.usage(".")), ok(access.usage(id, month)), ok(api.domains()), ok(api4.dbs()), ok(api4.ftp())]);
  return { plan: me?.package, disk: disk?.bytes, bandwidth: traffic?.usage.bandwidth, domains: dom?.domains ?? [], databases: db?.databases.length, ftp: ftp?.accounts.length };
}

// "used / limit" with a bar; a package limit of 0 means unlimited (no bar).
function limited(label: string, used: number, limit: number | undefined, fmt: (n: number) => string = String): Row {
  if (limit === undefined) return { label, value: fmt(used) };
  if (limit === 0) return { label, value: `${fmt(used)} / Unlimited` };
  return { label, value: `${fmt(used)} / ${fmt(limit)}`, used, max: limit, bad: used >= limit };
}

const heading = (t: string) => <li className="border-t border-slate-200 px-4 py-2 text-xs uppercase text-slate-400 dark:border-slate-700">{t}</li>;
const info = (label: string, value: string) => (
  <li className="flex justify-between gap-3 border-t border-slate-200 px-4 py-2.5 text-sm dark:border-slate-700">
    <span>{label}</span><span className="break-all text-right text-slate-600 dark:text-slate-300">{value}</span>
  </li>
);

export default function UserHome({ me, go, domainId, setDomainId }: { me: User; go: (p: Page, f?: DomainFocus) => void; domainId?: number; setDomainId: (id: number) => void }) {
  const [query, setQuery] = useState("");
  const [d, setD] = useState<Data>({ domains: [] });
  const [error, setError] = useState("");
  useEffect(() => { let alive = true; load(me.id).then((v) => alive && setD(v)); return () => { alive = false; }; }, [me.id]);

  const selectable = d.domains.filter((x) => x.type !== "alias");
  const domain = selectable.find((x) => x.id === domainId) ?? selectable.find((x) => x.type === "primary") ?? selectable[0];
  const open = (t: Tile) => {
    // phpMyAdmin opens straight away; without a database there is nothing to sign in to yet
    if (t.launch === "phpmyadmin" && d.databases !== 0) {
      setError("");
      openPhpMyAdmin().catch((e) => setError(e instanceof Error ? e.message : "failed"));
      return;
    }
    openPage(t);
  };
  const openPage = (t: Tile) => go(t.page, t.page === "domains" ? { domainId: t.tab ? domain?.id : undefined, tab: t.tab, add: t.add } : undefined);
  const sections = sectionsFor(me.role).map((s) => ({ ...s, tiles: s.tiles.filter((t) => matches(t, query)) })).filter((s) => s.tiles.length);

  const count = (...types: string[]) => d.domains.filter((x) => types.includes(x.type)).length;
  const plan = d.plan;
  const usage: Row[] = [
    limited("Domains", count("primary", "addon"), plan?.max_domains),
    limited("Subdomains", count("subdomain"), plan?.max_subdomains),
    limited("Domain pointers", count("alias"), plan?.max_aliases),
  ];
  if (d.ftp !== undefined) usage.push(limited("FTP accounts", d.ftp, plan?.max_ftp));
  if (d.databases !== undefined) usage.push(limited("Databases", d.databases, plan?.max_databases));

  return (
    <div className="space-y-4">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      <SearchBox query={query} setQuery={setQuery} onSubmit={() => { const first = sections[0]?.tiles[0]; if (query && first) open(first); }} />
      <div className="flex justify-end">
        {selectable.length > 0 ? (
          <label className="flex items-center gap-2 text-sm text-sky-700 dark:text-sky-300">Domain
            <select className="input !w-auto" value={domain?.id ?? ""} onChange={(e) => setDomainId(Number(e.target.value))}>
              {selectable.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
            </select>
          </label>
        ) : <span className="text-sm text-slate-500">No domain</span>}
      </div>
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_340px]">
        <TileSections sections={sections} query={query} onTile={open} />
        <aside className="space-y-3" aria-label="Statistics">
          <SideCard title="Your Account" subtitle="Statistics for your account" onMore={() => go("accounts")}>
            {heading("Limits")}
            {d.disk !== undefined && <SideRow r={limited("Disk space", d.disk, plan ? plan.disk_mb * 1048576 : undefined, fmtBytes)} />}
            {d.bandwidth && <SideRow r={limited("Bandwidth this month", d.bandwidth.bytes, d.bandwidth.limit_mb * 1048576, fmtBytes)} />}
            {plan && info("Memory", plan.memory_mb ? `${plan.memory_mb} MB` : "Unlimited")}
            {plan && info("CPU", plan.cpu_percent ? `${plan.cpu_percent}%` : "Unlimited")}
            {heading("Usage")}
            {usage.map((r) => <SideRow key={r.label} r={r} />)}
            {heading("Account info")}
            {info("Domain", domain?.name ?? "none")}
            {info("PHP version", domain ? (domain.php_version ? `PHP ${domain.php_version}` : "static") : "none")}
            {plan && info("Package", plan.name)}
            {info("Active since", new Date(me.created_at).toLocaleString())}
          </SideCard>
          <SideCard title="Domains" subtitle="Change domain options" onMore={() => go("domains", { domainId: domain?.id, tab: "settings" })} />
        </aside>
      </div>
    </div>
  );
}
