// Small two-tone icon set (own drawings, inline SVG so it works under the panel's strict CSP).
const shapes = {
  userPlus: { tint: "M9 12a4 4 0 100-8 4 4 0 000 8zM2 20c0-3.5 3.1-6 7-6s7 2.5 7 6z", line: "M18 8v6M15 11h6" },
  users: { tint: "M9 11a3.5 3.5 0 100-7 3.5 3.5 0 000 7zM2.5 20c0-3.3 2.9-5.5 6.5-5.5s6.5 2.2 6.5 5.5z", line: "M16 5.2a3 3 0 010 5.6M18 14.8c2.1.8 3.5 2.6 3.5 5.2" },
  box: { tint: "M12 3l8 4.5v9L12 21l-8-4.5v-9z", line: "M4 7.5l8 4.5 8-4.5M12 12v9" },
  globe: { tint: "M12 3a9 9 0 100 18 9 9 0 000-18z", line: "M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18" },
  folder: { tint: "M3 6.5A1.5 1.5 0 014.500 5H9l2 2.500h8.500A1.5 1.5 0 0121 9v9a1.5 1.5 0 01-1.500 1.500h-15A1.5 1.5 0 013 18z", line: "M3 11h18" },
  database: { tint: "M5 6c0-1.700 3.100-3 7-3s7 1.300 7 3v12c0 1.700-3.100 3-7 3s-7-1.300-7-3z", line: "M5 6c0 1.700 3.100 3 7 3s7-1.300 7-3M5 12c0 1.700 3.100 3 7 3s7-1.300 7-3" },
  dns: { tint: "M9 3h6v5H9zM2.500 16h6v5h-6zM15.500 16h6v5h-6z", line: "M12 8v4M5.500 16v-4h13v4" },
  upload: { tint: "M4 4h16v16H4z", line: "M12 16V8M8.500 11.500L12 8l3.500 3.500" },
  key: { tint: "M8 20a5 5 0 100-10 5 5 0 000 10z", line: "M11.500 11.500L20 3M16 7l3 3M14 9l2 2" },
  lock: { tint: "M5 11h14v10H5z", line: "M8 11V7.500a4 4 0 018 0V11M12 15v3" },
  shield: { tint: "M12 3l8 3v5.500c0 5-3.400 8.200-8 9.500-4.600-1.300-8-4.500-8-9.500V6z", line: "M8.500 12l2.500 2.500 4.500-5" },
  php: { tint: "M3 4h18v16H3z", line: "M3 8.500h18M9 12l-2.500 2.500L9 17M15 12l2.500 2.500L15 17" },
  chart: { tint: "M3 3h18v18H3z", line: "M6.500 16l3.500-5 3 3 4.500-7" },
  server: { tint: "M4 4h16v6H4zM4 14h16v6H4z", line: "M7.500 7h.01M7.500 17h.01M12 7h5M12 17h5" },
  signpost: { tint: "M4 5h13l3 2.500-3 2.500H4zM20 12H7l-3 2.500L7 17h13z", line: "M12 3v2M12 10v2M12 17v4" },
  pointer: { tint: "M3 4h18v12H3z", line: "M8 20h8M12 16v4M10 7l6 3-2.500 1L12 13.500z" },
  folderLock: { tint: "M3 6.500A1.500 1.500 0 014.500 5H9l2 2.500h8.500A1.500 1.500 0 0121 9v9a1.500 1.500 0 01-1.500 1.500h-15A1.500 1.500 0 013 18z", line: "M9.500 13.500h5V17h-5zM10.500 13.500V12a1.500 1.500 0 013 0v1.500" },
  phone: { tint: "M7 3h10v18H7z", line: "M9.500 12l1.800 1.800 3.200-3.600M11 18h2" },
  mail: { tint: "M3 5h18v14H3z", line: "M3 7l9 7 9-7" },
  alert: { tint: "M5 3h10l4 4v14H5z", line: "M12 9v5M12 17h.01" },
};

const tones = {
  blue: "fill-sky-200 stroke-sky-600 dark:fill-sky-900 dark:stroke-sky-300",
  orange: "fill-orange-200 stroke-orange-500 dark:fill-orange-900 dark:stroke-orange-300",
  purple: "fill-indigo-200 stroke-indigo-500 dark:fill-indigo-900 dark:stroke-indigo-300",
  green: "fill-emerald-200 stroke-emerald-600 dark:fill-emerald-900 dark:stroke-emerald-300",
};
export type Tone = keyof typeof tones;

export type IconName = keyof typeof shapes;

export default function Icon({ name, tone = "blue", className = "h-11 w-11" }: { name: IconName; tone?: Tone; className?: string }) {
  const s = shapes[name];
  return (
    <svg viewBox="0 0 24 24" className={className} aria-hidden="true" fill="none" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
      <path d={s.tint} className={tones[tone]} />
      <path d={s.line} className="stroke-sky-800 dark:stroke-sky-200" />
    </svg>
  );
}
