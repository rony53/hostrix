// One account as seen by an administrator or reseller: open its hosting tools, change its plan
// or password, suspend or delete it.
import { FormEvent, useState } from "react";
import { api, Pkg, User } from "../api";
import { Page } from "../nav";
import { preferAccount } from "./AccountPicker";
import { generatePassword } from "./CreateDatabase";
import { Block, HeadButton, PageHead } from "./DbUi";
import Icon, { IconName, Tone } from "./Icon";
import Modal from "./Modal";
import ResellerAllowance from "./ResellerAllowance";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
const tools: [string, Page, IconName, Tone][] = [
  ["Domains", "domains", "globe", "blue"], ["File Manager", "files", "folder", "orange"], ["Databases", "databases", "database", "blue"],
  ["DNS Records", "dns", "dns", "purple"], ["FTP and SSH", "access", "key", "orange"],
];

export default function ManageAccount({ me, account, packages, go, onBack, onChanged }: {
  me: User; account: User; packages: Pkg[]; go: (p: Page) => void; onBack: () => void; onChanged: () => void;
}) {
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [pkg, setPkg] = useState(String(account.package_id ?? ""));
  const [changing, setChanging] = useState(false);
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [off2fa, setOff2fa] = useState(false);
  const hosting = account.role === "user";

  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setError(""); setNote("");
    try { await fn(); setNote(ok); onChanged(); } catch (e) { setError(errMsg(e)); }
  };
  const open = (p: Page) => { preferAccount(account.id); go(p); };

  async function savePassword(e: FormEvent) {
    e.preventDefault();
    if (password.length < 12) return;
    setChanging(false);
    await run(() => api.resetPassword(account.id, password, off2fa), `Password changed. ${account.username} has been signed out everywhere.`);
    setPassword(""); setShow(false); setOff2fa(false);
  }

  return (
    <div className="space-y-8">
      <PageHead title={`Manage ${account.username}`}>
        <HeadButton icon="user" onClick={onBack}>All Accounts</HeadButton>
      </PageHead>
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}

      <Block title="Overview" text="Details of this account.">
        <dl className="card grid gap-3 text-sm sm:grid-cols-3">
          <div><dt className="text-xs text-slate-500">User name</dt><dd>{account.username}</dd></div>
          <div><dt className="text-xs text-slate-500">E-mail</dt><dd className="break-all">{account.email}</dd></div>
          <div><dt className="text-xs text-slate-500">Role</dt><dd>{account.role}</dd></div>
          <div><dt className="text-xs text-slate-500">Status</dt><dd>{account.status}{account.suspend_reason ? ` (${account.suspend_reason})` : ""}</dd></div>
          <div><dt className="text-xs text-slate-500">Two-factor</dt><dd>{account.totp_enabled ? "on" : "off"}</dd></div>
          <div><dt className="text-xs text-slate-500">Created</dt><dd>{new Date(account.created_at).toLocaleDateString()}</dd></div>
        </dl>
      </Block>

      {hosting && (
        <Block title="Manage Hosting" text="Open this customer's tools. The customer stays selected on each page.">
          <ul className="card grid grid-cols-2 gap-1 sm:grid-cols-5">
            {tools.map(([label, page, icon, tone]) => (
              <li key={page}><button onClick={() => open(page)} className="flex w-full flex-col items-center gap-2 rounded p-3 text-xs hover:bg-sky-50 dark:hover:bg-slate-700"><Icon name={icon} tone={tone} />{label}</button></li>
            ))}
          </ul>
        </Block>
      )}

      {hosting && (
        <Block title="Package" text="The package sets this account's limits.">
          <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); run(() => api.setPackage(account.id, Number(pkg)), "Package changed."); }}>
            <select aria-label="Package" className="input !w-64" value={pkg} onChange={(e) => setPkg(e.target.value)} required>
              <option value="">Select…</option>{packages.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
            <button className="btn" disabled={!pkg || Number(pkg) === account.package_id}>Change package</button>
          </form>
        </Block>
      )}

      {account.role === "reseller" && me.role === "admin" && <ResellerAllowance account={account} />}

      <Block title="Access" text="Set a new panel password, suspend the account or delete it.">
        <div className="flex flex-wrap gap-2">
          <button className="btn-ghost" onClick={() => setChanging(true)}>Change password</button>
          {account.status === "active"
            ? <button className="btn-ghost" onClick={() => { if (window.confirm(`Suspend ${account.username}? Their processes are stopped and logins blocked.`)) run(() => api.suspend(account.id, "suspended from panel"), "Account suspended."); }}>Suspend</button>
            : <button className="btn-ghost" onClick={() => run(() => api.unsuspend(account.id), "Account active again.")}>Unsuspend</button>}
          <button className="btn-danger" onClick={async () => {
            if (!window.confirm(`Permanently delete ${account.username} and all of their files? This cannot be undone.`)) return;
            setError("");
            try { await api.deleteAccount(account.id); preferAccount(undefined); onChanged(); onBack(); } catch (e) { setError(errMsg(e)); }
          }}>Delete account</button>
        </div>
      </Block>

      {changing && (
        <Modal title={`New password for ${account.username}`} onClose={() => setChanging(false)}>
          <form className="space-y-3" onSubmit={savePassword}>
            <p className="text-sm text-slate-500">This is the panel sign-in password. The account is signed out everywhere.</p>
            <div><label className="label" htmlFor="acc-pw">New password (at least 12 characters)</label>
              <input id="acc-pw" autoFocus className="input" type={show ? "text" : "password"} autoComplete="new-password" minLength={12} value={password} onChange={(e) => setPassword(e.target.value)} required /></div>
            <div className="flex gap-2">
              <button type="button" className="btn-ghost" onClick={() => { setPassword(generatePassword()); setShow(true); }}>Generate</button>
              <button type="button" className="btn-ghost" onClick={() => setShow((s) => !s)}>{show ? "Hide" : "Show"}</button>
            </div>
            {me.role === "admin" && account.totp_enabled && <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={off2fa} onChange={(e) => setOff2fa(e.target.checked)} /> Also switch off two-factor authentication</label>}
            <div className="flex justify-end gap-2"><button type="button" className="btn-ghost" onClick={() => setChanging(false)}>Cancel</button><button className="btn">Change password</button></div>
          </form>
        </Modal>
      )}
    </div>
  );
}
