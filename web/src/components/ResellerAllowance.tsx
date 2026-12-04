// Administrator's view of one reseller: its package and what it has handed out.
import { useEffect, useState } from "react";
import { User } from "../api";
import { ResellerOverview, ResellerPkg, resellers } from "../resellerApi";
import { SideRow } from "./Dash";
import { Block } from "./DbUi";
import { planRows } from "./ResellerPlan";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

export default function ResellerAllowance({ account }: { account: User }) {
  const [list, setList] = useState<ResellerPkg[]>([]);
  const [view, setView] = useState<ResellerOverview | null>(null);
  const [choice, setChoice] = useState("0");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const load = () => resellers.overview(account.id).then((r) => { setView(r); setChoice(String(r.limits.reseller_package_id ?? 0)); }).catch((e) => setError(errMsg(e)));
  useEffect(() => { load(); resellers.packages().then((r) => setList(r.reseller_packages)).catch((e) => setError(errMsg(e))); }, [account.id]);

  async function save() {
    setError(""); setNote("");
    try { await resellers.assign(account.id, Number(choice)); setNote("Reseller package changed."); await load(); } catch (e) { setError(errMsg(e)); }
  }

  return (
    <Block title="Reseller package" text="Sets this reseller's limits. Accounts that already exist are kept even if they exceed a new limit.">
      <div className="space-y-3">
        {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
        {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
        <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); save(); }}>
          <select aria-label="Reseller package" className="input !w-64" value={choice} onChange={(e) => setChoice(e.target.value)}>
            <option value="0">None (no limits)</option>{list.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
          <button className="btn" disabled={!view || Number(choice) === (view.limits.reseller_package_id ?? 0)}>Change package</button>
        </form>
        {view && <ul className="card overflow-hidden !p-0">{planRows(view).map((r) => <SideRow key={r.label} r={r} />)}</ul>}
      </div>
    </Block>
  );
}
