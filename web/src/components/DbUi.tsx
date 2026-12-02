// Shared pieces of the database screens: page heading with its buttons, sections and small icons.
import { ReactNode } from "react";

const paths = {
  database: "M5 6c0-1.7 3.1-3 7-3s7 1.3 7 3-3.1 3-7 3-7-1.3-7-3zM5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3",
  user: "M12 11a4 4 0 100-8 4 4 0 000 8zM5 21c0-4 3-6 7-6s7 2 7 6",
  gear: "M12 15a3 3 0 100-6 3 3 0 000 6zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2",
  file: "M6 3h8l4 4v14H6zM14 3v4h4",
  table: "M3 5h18v14H3zM3 10h18M3 14.5h18M9 10v9",
  eye: "M2 12s3.5-6.5 10-6.5S22 12 22 12s-3.5 6.5-10 6.5S2 12 2 12zM12 9.5a2.5 2.5 0 100 5 2.5 2.5 0 000-5z",
  clock: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 7v5l3 2",
  swap: "M4 8h14l-4-4M20 16H6l4 4",
  code: "M4 5h16v14H4zM10 9l-3 3 3 3M14 9l3 3-3 3",
  text: "M4 6h9M8.5 4v2M6 6c1 4 4 7 7 8M11 6c-1 4-4 7-7 8M12 21l4.5-10L21 21M13.7 17.5h5.6",
  upload: "M12 15V4M8 8l4-4 4 4M5 15v5h14v-5",
  archive: "M4 4h16v4H4zM6 8v12h12V8M12 11v5M9.5 13.5L12 16l2.5-2.5",
  search: "M11 4a7 7 0 100 14 7 7 0 000-14zM16 16l5 5",
  wrench: "M15 4a5 5 0 00-5 6l-7 7 4 4 7-7a5 5 0 006-5l-3 3-4-1-1-4z",
  rocket: "M5 19c1-4 3-5 3-5M14 4c4-1 6 0 6 0s1 2 0 6c-2 5-8 8-8 8l-6-6s3-6 8-8zM15 8h.01",
  plus: "M12 5v14M5 12h14",
};
export type Glyph = keyof typeof paths;

export function G({ name, className = "h-4 w-4" }: { name: Glyph; className?: string }) {
  return <svg viewBox="0 0 24 24" className={className} aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"><path d={paths[name]} /></svg>;
}

export function HeadButton({ icon, children, onClick, disabled, title }: { icon: Glyph; children: ReactNode; onClick: () => void; disabled?: boolean; title?: string }) {
  return <button type="button" onClick={onClick} disabled={disabled} title={title}
    className="inline-flex items-center gap-2 rounded bg-sky-700 px-4 py-2 text-xs font-semibold uppercase text-white hover:bg-sky-600 disabled:opacity-50"><G name={icon} />{children}</button>;
}

export function PageHead({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="space-y-2">
      <h1 className="border-b border-slate-200 pb-3 text-2xl dark:border-slate-700">{title}</h1>
      <div className="flex flex-wrap justify-end gap-2">{children}</div>
    </div>
  );
}

export function Block({ title, text, children }: { title: string; text: string; children: ReactNode }) {
  return (
    <section className="space-y-2" aria-label={title}>
      <h2 className="text-lg font-semibold">{title}</h2>
      <p className="text-sm text-slate-600 dark:text-slate-300">{text}</p>
      {children}
    </section>
  );
}

export const panel = "overflow-x-auto rounded border border-slate-200 bg-white dark:border-slate-700 dark:bg-slate-800";
export const outline = "inline-flex items-center justify-center gap-2 rounded border border-sky-700 px-3 py-1.5 text-sm text-sky-800 hover:bg-sky-50 disabled:opacity-40 dark:border-sky-400 dark:text-sky-300 dark:hover:bg-slate-700";
export const outlineDanger = "inline-flex items-center justify-center gap-2 rounded border border-red-700 px-3 py-1.5 text-sm text-red-700 hover:bg-red-50 dark:border-red-400 dark:text-red-400 dark:hover:bg-slate-700";
