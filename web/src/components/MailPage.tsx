// The frame the forwarder, reply, spam and mailing list pages share.
import { ReactNode, useCallback, useEffect, useState } from "react";
import { User } from "../api";
import { apiMail, FeatureDomain, MailFeatures } from "../apiMail";
import { AccountSelect, useAccountPicker } from "./AccountPicker";
import MailUpgrade from "./MailUpgrade";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

export type Run = (fn: () => Promise<unknown>, ok: string) => Promise<boolean>;

export default function MailPage({ me, onMail, children }: { me: User; onMail: () => void; children: (data: MailFeatures, run: Run, busy: boolean) => ReactNode }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [data, setData] = useState<MailFeatures | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const ready = !manager || accountId !== undefined;

  const load = useCallback(() => {
    if (!ready) return;
    apiMail.features(accountId).then(setData).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);
  useEffect(() => { setData(null); setError(""); setNote(""); load(); }, [load]);

  const run: Run = async (fn, ok) => {
    setError(""); setNote(""); setBusy(true);
    try { await fn(); setNote(ok); load(); return true; }
    catch (e) { setError(errMsg(e)); return false; }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      {data && !data.available && <p className="card text-sm">No mail server is installed on this system.{me.role !== "admin" && " Ask your administrator to add it."}</p>}
      {data?.available && !data.ready && <MailUpgrade admin={me.role === "admin"} onDone={load} />}
      {data?.available && data.domains.length === 0 && <p className="card text-sm">Turn on e-mail for a domain first. <button className="underline" onClick={onMail}>Go to E-mail Accounts</button></p>}
      {data?.available && data.domains.length > 0 && <div key={accountId ?? 0} className="space-y-6">{children(data, run, busy || !data.ready)}</div>}
    </div>
  );
}

export function DomainSelect({ domains, value, onChange, at, disabled }: { domains: FeatureDomain[]; value: number; onChange: (id: number) => void; at?: boolean; disabled?: boolean }) {
  return (
    <select aria-label="Domain" className="input" value={value} disabled={disabled} onChange={(e) => onChange(Number(e.target.value))}>
      {domains.map((d) => <option key={d.id} value={d.id}>{at ? "@" : ""}{d.name}</option>)}
    </select>
  );
}

// the chosen domain, or the first one
export const pick = (domains: FeatureDomain[], id: number) => (domains.some((d) => d.id === id) ? id : domains[0].id);
