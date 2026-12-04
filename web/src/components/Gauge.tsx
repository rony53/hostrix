// Progress indicators for disk, bandwidth, CPU and memory.

// red near the limit, amber when it is getting close
const tone = (pct: number) => (pct >= 90 ? "bg-red-500" : pct >= 70 ? "bg-amber-500" : "bg-emerald-500");

export const share = (value: number, max: number) => (max > 0 ? Math.min(100, (value / max) * 100) : 0);

export function Bar({ label, value, max }: { label: string; value: number; max: number }) {
  const pct = share(value, max);
  return (
    <div className="mt-1 h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-700" role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct)}>
      <div className={`h-full rounded-full transition-[width] duration-700 motion-reduce:transition-none ${tone(pct)}`} style={{ width: `${pct}%` }} />
    </div>
  );
}

// A card for one resource: the amount in large type, the share of the limit as a bar. max 0 = no limit.
export function Gauge({ label, text, of, value, max }: { label: string; text: string; of: string; value: number; max: number }) {
  return (
    <div className="card">
      <div className="flex items-baseline justify-between gap-2 text-sm">
        <span className="font-medium">{label}</span>
        {max > 0 && <span className="tabular-nums text-slate-500 dark:text-slate-400">{Math.round(share(value, max))}%</span>}
      </div>
      <div className="mt-1 text-2xl font-semibold tabular-nums">{text}</div>
      <div className="text-xs text-slate-500 dark:text-slate-400">{of}</div>
      {max > 0 ? <Bar label={label} value={value} max={max} /> : <div className="mt-1 h-2 rounded-full border border-dashed border-slate-300 dark:border-slate-600" aria-hidden="true" />}
    </div>
  );
}
