import { FormEvent, useEffect, useState } from "react";
import { api, Pkg, User } from "../api";
import ManageAccount from "../components/ManageAccount";
import { access } from "../apiAccess";
import { ResellerPkg, resellers } from "../resellerApi";
import { Page } from "../nav";

export default function Accounts({ me, go }: { me: User; go: (p: Page) => void }) {
  const [managing, setManaging] = useState<number | null>(null);
  const canManage = me.role === "admin" || me.role === "reseller";
  const [accounts, setAccounts] = useState<User[]>([]);
  const [packages, setPackages] = useState<Pkg[]>([]);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [form, setForm] = useState({ username: "", email: "", password: "", role: "user", package_id: "", reseller_package_id: "" });
  const [resellerPkgs, setResellerPkgs] = useState<ResellerPkg[]>([]);
  useEffect(() => { if (me.role === "admin") resellers.packages().then((r) => setResellerPkgs(r.reseller_packages)).catch(() => undefined); }, [me.role]);

  const load = () => api.accounts().then((r) => setAccounts(r.accounts)).catch((e) => setError(e.message));
  useEffect(() => { load(); if (canManage) api.packages().then((r) => setPackages(r.packages)).catch(() => undefined); }, [canManage]);

  async function create(e: FormEvent) {
    e.preventDefault(); setError(""); setNote("");
    try {
      const r = await api.createAccount({ ...form, package_id: form.role === "user" ? Number(form.package_id) : undefined,
        reseller_package_id: form.role === "reseller" && form.reseller_package_id ? Number(form.reseller_package_id) : undefined });
      setNote(`Created ${r.account.username}.` + (r.warnings?.length ? ` Warnings: ${r.warnings.join("; ")}` : ""));
      setForm({ username: "", email: "", password: "", role: "user", package_id: "", reseller_package_id: "" });
      load();
    } catch (err) { setError(err instanceof Error ? err.message : "failed"); }
  }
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
    return <ManageAccount me={me} account={selected} packages={packages} go={go} onBack={() => setManaging(null)} onChanged={load} />;
  }

  return (
    <div className="space-y-6">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      {canManage && (
        <form onSubmit={create} className="card grid gap-3 sm:grid-cols-2 lg:grid-cols-3" aria-label="Create account">
          <h2 className="text-lg font-semibold sm:col-span-2 lg:col-span-3">Create account</h2>
          <div><label className="label" htmlFor="nu">Username</label><input id="nu" className="input" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} pattern="[a-z][a-z0-9]{2,23}" title="3-24 lowercase letters/digits, starting with a letter" required /></div>
          <div><label className="label" htmlFor="ne">Email</label><input id="ne" className="input" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required /></div>
          <div><label className="label" htmlFor="np">Password (min 12)</label><input id="np" className="input" type="password" autoComplete="new-password" minLength={12} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required /></div>
          {me.role === "admin" && (
            <div><label className="label" htmlFor="nr">Role</label>
              <select id="nr" className="input" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}><option value="user">User</option><option value="reseller">Reseller</option><option value="admin">Admin</option></select></div>
          )}
          {form.role === "user" && (
            <div><label className="label" htmlFor="npk">Package</label>
              <select id="npk" className="input" value={form.package_id} onChange={(e) => setForm({ ...form, package_id: e.target.value })} required>
                <option value="">Select…</option>{packages.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.disk_mb} MB)</option>)}</select></div>
          )}
          {form.role === "reseller" && (
            <div><label className="label" htmlFor="nrp">Reseller package</label>
              <select id="nrp" className="input" value={form.reseller_package_id} onChange={(e) => setForm({ ...form, reseller_package_id: e.target.value })}>
                <option value="">None (no limits)</option>{resellerPkgs.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></div>
          )}
          <div className="flex items-end"><button className="btn">Create</button></div>
        </form>
      )}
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
