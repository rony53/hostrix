import { FormEvent, useEffect, useState } from "react";
import { api, User } from "../api";
import { access } from "../apiAccess";
import CopyButton from "./CopyButton";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

// A one-time address that signs a browser in to a customer account: the caller's own for a
// customer, a chosen one for an administrator or reseller.
export default function LoginLinkCard({ me }: { me: User }) {
  const own = me.role === "user";
  const [customers, setCustomers] = useState<User[]>([]);
  const [target, setTarget] = useState(own ? String(me.id) : "");
  const [link, setLink] = useState<{ url: string; expires_at: string; who: string; id: number } | null>(null);
  const [note, setNote] = useState("");
  const [now, setNow] = useState(Date.now());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!own) api.accounts().then((r) => setCustomers(r.accounts.filter((a) => a.role === "user" && a.status === "active"))).catch((e) => setError(errMsg(e)));
  }, [own]);
  useEffect(() => { if (!link) return; const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, [link]);

  const left = link ? Math.max(0, Math.round((new Date(link.expires_at).getTime() - now) / 1000)) : 0;

  async function create(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError(""); setNote(""); setLink(null);
    try {
      const r = await access.loginUrl(Number(target));
      setNow(Date.now());
      setLink({ ...r, id: Number(target), who: own ? me.username : customers.find((c) => String(c.id) === target)?.username ?? "" });
    } catch (err) { setError(errMsg(err)); } finally { setBusy(false); }
  }

  async function remove() {
    if (!link) return;
    setBusy(true); setError(""); setNote("");
    try {
      const r = await access.deleteLoginUrls(link.id);
      setNote(r.deleted ? "Login URL deleted. It no longer works." : `Nothing to delete: the login URL for ${link.who} had already been used or had expired.`);
      setLink(null);
    } catch (err) { setError(errMsg(err)); } finally { setBusy(false); }
  }

  return (
    <form onSubmit={create} className="card space-y-3" aria-label="Login URL">
      <h2 className="text-lg font-semibold">Login URL</h2>
      <p className="text-sm text-slate-500 dark:text-slate-400">
        {own ? "An address that signs a browser in to your account without your password or two-factor code." : "An address that signs a browser in to a customer's account without their password."} It works once, within 2 minutes. Whoever opens it first is in, so share it with care.
      </p>
      <div className="flex flex-wrap items-end gap-3">
        {!own && (
          <div className="min-w-52 flex-1">
            <label className="label" htmlFor="lc">Customer</label>
            <select id="lc" className="input" value={target} onChange={(e) => { setTarget(e.target.value); setLink(null); setNote(""); }} required>
              <option value="">{customers.length ? "Choose a customer" : "No active customers"}</option>
              {customers.map((c) => <option key={c.id} value={c.id}>{c.username}</option>)}
            </select>
          </div>
        )}
        <button className="btn" disabled={busy}>{busy ? "Creating…" : "Create login URL"}</button>
      </div>
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-slate-600 dark:text-slate-300">{note}</p>}
      {link && (left > 0 ? (
        <div className="space-y-2 rounded border border-sky-300 bg-sky-50 p-3 text-sm dark:border-sky-700 dark:bg-sky-950">
          <p className="font-medium" role="status">Login URL for {link.who} is ready</p>
          <div className="flex items-start gap-2">
            <code className="block min-w-0 flex-1 select-all break-all rounded bg-white p-2 text-xs dark:bg-slate-900">{link.url}</code>
            <CopyButton value={link.url} className="btn" onFail={() => setError("Copying was blocked. Select the address and copy it.")} />
            <button type="button" className="btn-danger" disabled={busy} onClick={remove}>Delete</button>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">Expires in {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}. The session it opens lasts 30 minutes and cannot change the password, two-factor or API tokens.{own && " To try it yourself, open it in a private window."}</p>
        </div>
      ) : <p className="text-sm text-slate-500" role="status">That login URL has expired. Create a new one.</p>)}
    </form>
  );
}
