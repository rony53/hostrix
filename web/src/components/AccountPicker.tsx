import { useEffect, useState } from "react";
import { api, User } from "../api";

// The customer an administrator is working on; it follows them from page to page.
let preferred: number | undefined;
export const preferAccount = (id: number | undefined) => { preferred = id; };

// Administrators and resellers act on a customer's hosting account; users always act on their own.
export function useAccountPicker(me: User) {
  const manager = me.role !== "user";
  const [customers, setCustomers] = useState<User[]>([]);
  const [accountId, setAccountId] = useState<number | undefined>(manager ? undefined : undefined);
  useEffect(() => {
    if (!manager) return;
    api.accounts().then((r) => {
      const us = r.accounts.filter((a) => a.role === "user");
      setCustomers(us);
      setAccountId((cur) => cur ?? (us.find((a) => a.id === preferred) ?? us[0])?.id);
    }).catch(() => undefined);
  }, [manager]);
  const choose = (id: number) => { preferred = id; setAccountId(id); };
  return { manager, customers, accountId, setAccountId: choose };
}

export function AccountSelect({ customers, accountId, setAccountId }: { customers: User[]; accountId?: number; setAccountId: (id: number) => void }) {
  return (
    <label className="flex items-center gap-2 text-sm">
      <span className="text-slate-500 dark:text-slate-400">Customer account</span>
      <select className="input w-auto" value={accountId ?? ""} onChange={(e) => setAccountId(Number(e.target.value))}>
        {customers.length === 0 && <option value="">No hosting accounts</option>}
        {customers.map((c) => <option key={c.id} value={c.id}>{c.username}</option>)}
      </select>
    </label>
  );
}
