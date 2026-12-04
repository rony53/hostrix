import { useEffect, useState } from "react";
import { api, fmtBytes, fmtUptime, Service, Stats, UpdateInfo, User } from "../api";
import { Row, SearchBox, SideCard, SideRow, TileSections } from "../components/Dash";
import { planRows } from "../components/ResellerPlan";
import { access } from "../apiAccess";
import { ResellerOverview, resellers } from "../resellerApi";
import { matches, Page, sectionsFor } from "../nav";

// Dashboard for administrators and resellers (customers get UserHome).
export default function Home({ me, go }: { me: User; go: (p: Page) => void }) {
  const admin = me.role === "admin";
  const [query, setQuery] = useState("");
  const [stats, setStats] = useState<Stats | null>(null);
  const [services, setServices] = useState<Service[]>([]);
  const [counts, setCounts] = useState<Row[]>([]);
  const [update, setUpdate] = useState<UpdateInfo | null>(null);

  // asked once per visit of the dashboard; a failed check stays silent here and is explained on the Update page
  useEffect(() => {
    if (!admin) return;
    let alive = true;
    api.updateCheck().then((i) => alive && setUpdate(i)).catch(() => undefined);
    return () => { alive = false; };
  }, [admin]);

  useEffect(() => {
    if (!admin) return;
    let alive = true;
    const tick = () => {
      api.stats().then((s) => alive && setStats(s)).catch(() => undefined);
      api.services().then((r) => alive && setServices(r.services)).catch(() => undefined);
    };
    tick();
    const t = setInterval(tick, 10000);
    return () => { alive = false; clearInterval(t); };
  }, [admin]);

  const reseller = me.role === "reseller";
  const [plan, setPlan] = useState<ResellerOverview | null>(null);
  const [actual, setActual] = useState<{ disk: number; traffic: number }>();
  const [suspended, setSuspended] = useState<string[]>([]);
  useEffect(() => {
    if (!reseller) return;
    let alive = true;
    resellers.overview(me.id).then((r) => alive && setPlan(r)).catch(() => undefined);
    access.usageList(new Date().toISOString().slice(0, 7)).then((r) => alive && setActual({
      disk: r.accounts.reduce((n, a) => n + a.disk.total_bytes, 0), traffic: r.accounts.reduce((n, a) => n + a.bandwidth.bytes, 0),
    })).catch(() => undefined);
    api.accounts().then((r) => alive && setSuspended(r.accounts.filter((a) => a.status === "suspended").map((a) => a.username))).catch(() => undefined);
    return () => { alive = false; };
  }, [reseller, me.id]);

  // Counts are best effort: a sidebar row is simply omitted if its request fails.
  useEffect(() => {
    let alive = true;
    const row = <T,>(p: Promise<T>, f: (v: T) => Row[]) => p.then(f).catch(() => [] as Row[]);
    Promise.all([
      row(api.accounts(), (r) => [
        { label: "User accounts", value: String(r.accounts.filter((a) => a.role === "user").length) },
        ...(admin ? [{ label: "Resellers", value: String(r.accounts.filter((a) => a.role === "reseller").length) }] : []),
        { label: "Suspended", value: String(r.accounts.filter((a) => a.status === "suspended").length), bad: r.accounts.some((a) => a.status === "suspended") },
      ]),
      row(api.packages(), (r) => [{ label: "Packages", value: String(r.packages.length) }]),
    ]).then((all) => alive && setCounts(all.flat()));
    return () => { alive = false; };
  }, [admin]);

  const sections = sectionsFor(me.role).map((s) => ({ ...s, tiles: s.tiles.filter((t) => matches(t, query)) })).filter((s) => s.tiles.length);
  const pct = (a: number, b: number) => (b ? Math.round((a / b) * 100) : 0);
  const usage: Row[] = stats ? [
    { label: "CPU", value: `${stats.cpu_percent.toFixed(1)}%`, used: stats.cpu_percent, max: 100, bad: stats.cpu_percent > 90 },
    { label: "Memory", value: `${fmtBytes(stats.mem_used)} / ${fmtBytes(stats.mem_total)}`, used: stats.mem_used, max: stats.mem_total, bad: pct(stats.mem_used, stats.mem_total) > 90 },
    { label: "Disk space", value: `${fmtBytes(stats.disk_used)} / ${fmtBytes(stats.disk_total)}`, used: stats.disk_used, max: stats.disk_total, bad: pct(stats.disk_used, stats.disk_total) > 90 },
    { label: "Swap", value: `${fmtBytes(stats.swap_used)} / ${fmtBytes(stats.swap_total)}`, used: stats.swap_used, max: stats.swap_total },
  ] : [];
  const down = services.filter((s) => s.active !== "active");

  return (
    <div className="space-y-4">
      {update?.available && (
        <div role="status" className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">
          <span><strong>Version {update.latest} is available.</strong> Installed: {update.current}.{update.notes && ` ${update.notes}`}</span>
          <button className="btn" onClick={() => go("update")}>View update</button>
        </div>
      )}
      <SearchBox query={query} setQuery={setQuery} onSubmit={() => { const first = sections[0]?.tiles[0]; if (query && first) go(first.page); }} />
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_340px]">
        <TileSections sections={sections} query={query} onTile={(t) => go(t.page)} />
        <aside className="space-y-3" aria-label="Statistics">
          {reseller && (
            <SideCard title="Your reseller plan" subtitle={plan ? plan.limits.package_name ?? "No package: no limits" : "Loading…"} onMore={() => go("usage")}>
              {plan && planRows(plan, actual).map((r) => <SideRow key={r.label} r={r} />)}
            </SideCard>
          )}
          <SideCard title="Account statistics" subtitle="Accounts under your control" onMore={() => go("accounts")}>
            {counts.map((r) => <SideRow key={r.label} r={r} />)}
          </SideCard>
          {admin && (
            <SideCard title="Server usage" subtitle={stats ? `${stats.hostname} · up ${fmtUptime(stats.uptime_secs)}` : "Loading…"} onMore={() => go("status")}>
              {usage.map((r) => <SideRow key={r.label} r={r} />)}
            </SideCard>
          )}
          {reseller && (
            <SideCard title="Needs attention" subtitle={suspended.length ? `${suspended.length} suspended` : "No suspended accounts"} onMore={() => go("accounts")}>
              {suspended.map((name) => <SideRow key={name} r={{ label: name, value: "suspended", bad: true }} />)}
            </SideCard>
          )}
          {admin && (
            <SideCard title="Services" subtitle={services.length === 0 ? "Loading…" : down.length ? `${down.length} not running` : "All services running"} onMore={() => go("status")}>
              {down.map((s) => <SideRow key={s.name} r={{ label: s.name, value: s.active, bad: true }} />)}
            </SideCard>
          )}
        </aside>
      </div>
    </div>
  );
}
