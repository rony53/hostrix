// Building blocks shared by the administrator and customer dashboards.
import { ReactNode, useEffect, useRef } from "react";
import Icon from "./Icon";
import { Section, Tile } from "../nav";

export interface Row { label: string; value: string; used?: number; max?: number; bad?: boolean }

export function SideRow({ r }: { r: Row }) {
  return (
    <li className="border-t border-slate-200 px-4 py-2.5 dark:border-slate-700">
      <div className="flex items-center gap-2 text-sm">
        <span aria-hidden="true" className={r.bad ? "text-amber-500" : "text-green-600 dark:text-green-400"}>{r.bad ? "!" : "✓"}</span>
        <span>{r.label}</span>
        <span className="ml-auto text-slate-600 dark:text-slate-300">{r.value}</span>
      </div>
      {r.max !== undefined && <progress className="mt-1 !h-1" value={Math.min(r.used ?? 0, r.max)} max={r.max || 1} aria-label={r.label} />}
    </li>
  );
}

export function SideCard({ title, subtitle, onMore, children }: { title: string; subtitle: string; onMore: () => void; children?: ReactNode }) {
  return (
    <section className="overflow-hidden rounded border border-slate-200 bg-white dark:border-slate-700 dark:bg-slate-800">
      <div className="flex items-start gap-3 p-4">
        <div><h2 className="text-lg">{title}</h2><p className="text-xs text-slate-500 dark:text-slate-400">{subtitle}</p></div>
        <button className="ml-auto rounded bg-sky-800 px-3 py-1.5 text-xs font-semibold uppercase text-white hover:bg-sky-700" onClick={onMore} aria-label={`View more: ${title}`}>View more</button>
      </div>
      {children && <ul>{children}</ul>}
    </section>
  );
}

export function SearchBox({ query, setQuery, onSubmit }: { query: string; setQuery: (v: string) => void; onSubmit: () => void }) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); ref.current?.focus(); } };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  return (
    <form role="search" onSubmit={(e) => { e.preventDefault(); onSubmit(); }} className="relative">
      <input ref={ref} className="input !rounded !py-2.5 !pr-20 shadow" placeholder="Enter your search criteria…" aria-label="Search tools" value={query} onChange={(e) => setQuery(e.target.value)} />
      <kbd className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 rounded border border-slate-200 px-2 py-0.5 text-xs text-slate-500 dark:border-slate-600">Ctrl+K</kbd>
    </form>
  );
}

export function TileSections({ sections, query, onTile }: { sections: Section[]; query: string; onTile: (t: Tile) => void }) {
  return (
    <div className="space-y-5">
      {sections.map((s) => (
        <section key={s.title} className="overflow-hidden rounded border border-slate-200 bg-white dark:border-slate-700 dark:bg-slate-800">
          <h2 className="bg-sky-800 px-4 py-3 text-sm font-semibold uppercase text-white">{s.title}</h2>
          <ul className="grid grid-cols-2 gap-1 p-3 sm:grid-cols-3 md:grid-cols-4 xl:grid-cols-6 2xl:grid-cols-8">
            {s.tiles.map((t) => (
              <li key={t.label}>
                <button onClick={() => onTile(t)} className="flex h-full w-full flex-col items-center gap-2 rounded p-3 text-center text-xs hover:bg-sky-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-600 dark:hover:bg-slate-700">
                  <Icon name={t.icon} tone={t.tone} />
                  <span>{t.label}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      ))}
      {sections.length === 0 && <p className="card text-sm text-slate-500">Nothing matches “{query}”.</p>}
    </div>
  );
}
