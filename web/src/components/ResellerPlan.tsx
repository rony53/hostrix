// A reseller's limits against what has been handed out, as dashboard sidebar rows.
import { fmtBytes } from "../api";
import { mb, ResellerOverview } from "../resellerApi";
import { Row } from "./Dash";

function row(label: string, used: number, max: number, over: boolean, fmt: (n: number) => string): Row {
  if (max === 0) return { label, value: `${fmt(used)} / Unlimited` };
  return { label, value: `${fmt(used)} / ${fmt(max)}`, used, max, bad: !over && used >= max };
}

const size = (n: number) => (n === 0 ? "0 MB" : mb(n));

export function planRows({ limits, used }: ResellerOverview, actual?: { disk: number; traffic: number }): Row[] {
  const rows = [
    row("Accounts", used.accounts, limits.max_accounts, false, String),
    row("Disk allocated", used.disk_mb, limits.max_disk_mb, limits.allow_overcommit, size),
    row("Bandwidth allocated", used.bandwidth_mb, limits.max_bandwidth_mb, limits.allow_overcommit, size),
  ];
  if (actual) rows.push({ label: "Disk in use", value: fmtBytes(actual.disk) }, { label: "Traffic this month", value: fmtBytes(actual.traffic) });
  return rows;
}
