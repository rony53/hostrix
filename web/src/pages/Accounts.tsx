import { useEffect, useState } from "react";
import { api, Pkg, User } from "../api";
import ManageAccount from "../components/ManageAccount";
import { access } from "../apiAccess";
import { Page } from "../nav";

export default function Accounts({ me, go, added }: { me: User; go: (p: Page) => void; added?: { note: string; manage?: number } }) {
  const [managing, setManaging] = useState<number | null>(added?.manage ?? null);
  const canManage = me.role === "admin" || me.role === "reseller";
  const [accounts, setAccounts] = useState<User[]>([]);
  const [packages, setPackages] = useState<Pkg[]>([]);
  const [error, setError] = useState("");
  const [note, setNote] = useState(added?.note ?? "");
  const load = () => api.accounts().then((r) => setAccounts(r.accounts)).catch((e) => setError(e.message));
  useEffect(() => { load(); if (canManage) api.packages().then((r) => setPackages(r.packages)).catch(() => undefined); }, [canManage]);

  async function act(fn: () => Promise<unknown>, confirmMsg?: string) {
    if (confirmMsg && !window.confirm(confirmMsg)) return;
    setError(""); setNote("");
    try { await fn(); load(); } catch (err) { setError(err instanceof Error ? err.message : "failed"); }
  }

  // the tab is opened before the request, or the browser would block it as a pop-up
  async function signInAs(id: number) {
    const tab = window.open("about:blank", "_blank");
    setError(""); setNote("");
    try {
      const r = await access.loginUrl(id);
      if (!tab) { setNote(`Open this link within 2 minutes: ${r.url}`); return; }
      tab.opener = null; tab.location.href = r.url;
    } catch (err) { tab?.close(); setError(err instanceof Error ? err.message : "failed"); }
  }

  const selected = accounts.find((a) => a.id === managing);
  if (selected) {
    return (
      <div className="space-y-3">
        {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
        <ManageAccount me={me} account={selected} packages={packages} go={go} onBack={() => setManaging(null)} onChanged={load} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      {canManage && <div className="flex justify-end"><button className="btn" onClick={() => go("adduser")}>Add new user</button></div>}
      <div className="card overflow-x-auto p-0">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="p-3">User</th><th className="p-3">Role</th><th className="p-3">Status</th><th className="p-3">Email</th><th className="p-3 text-right">Actions</th></tr></thead>
          <tbody>
            {accounts.map((a) => (
              <tr key={a.id} className="border-t border-slate-200 dark:border-slate-700">
                <td className="p-3 font-medium">{a.username}{a.id === me.id && <span className="ml-1 text-xs text-slate-400">(you)</span>}</td>
                <td className="p-3">{a.role}</td>
                <td className="p-3">{a.status === "active" ? <span className="text-green-600 dark:text-green-400">active</span> : <span className="text-amber-600 dark:text-amber-400">{a.status}</span>}</td>
                <td className="p-3 break-all">{a.email}</td>
                <td className="p-3 text-right space-x-1 whitespace-nowrap">
                  {canManage && a.id !== me.id && (<>
                    <button className="btn" onClick={() => setManaging(a.id)}>Manage</button>
                    {a.role === "user" && a.status === "active" && <button className="btn-ghost" onClick={() => signInAs(a.id)}>Log in</button>}
                    {a.status === "active"
                      ? <button className="btn-ghost" onClick={() => act(() => api.suspend(a.id, "suspended from panel"), `Suspend ${a.username}? Their processes are killed and logins blocked.`)}>Suspend</button>
                      : <button className="btn-ghost" onClick={() => act(() => api.unsuspend(a.id))}>Unsuspend</button>}
                    <button className="btn-danger" onClick={() => act(() => api.deleteAccount(a.id), `Permanently delete ${a.username} and all of their files? This cannot be undone.`)}>Delete</button>
                  </>)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
