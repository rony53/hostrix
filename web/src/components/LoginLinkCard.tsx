import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, User } from "../api";
import { access } from "../apiAccess";
import CopyButton from "./CopyButton";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

// minutes; 0 = never
const lifetimes = [[2, "2 minutes"], [60, "1 hour"], [1440, "1 day"], [10080, "7 days"], [43200, "30 days"], [0, "Never"]] as const;

type Link = { id: string; url: string; expires_at: string | null; account: number; who: string };

// what is left of a link: a countdown for the last hour, the date before that
function expiry(at: string | null, now: number) {
  if (at === null) return "Never expires";
  const left = Math.round((new Date(at).getTime() - now) / 1000);
  if (left <= 0) return "Expired";
  if (left > 3600) return `Expires ${new Date(at).toLocaleString()}`;
  return `Expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
}

// A one-time address that signs a browser in to a customer account: the caller's own for a
// customer, a chosen one for an administrator or reseller.
export default function LoginLinkCard({ me }: { me: User }) {
  const own = me.role === "user";
  const [customers, setCustomers] = useState<User[]>([]);
  const [target, setTarget] = useState(own ? String(me.id) : "");
  const [minutes, setMinutes] = useState("2");
  const [link, setLink] = useState<Link | null>(null);
  const [unused, setUnused] = useState<{ id: string; expires_at: string | null }[]>([]);
  const [note, setNote] = useState("");
  const [now, setNow] = useState(Date.now());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!own) api.accounts().then((r) => setCustomers(r.accounts.filter((a) => a.role === "user" && a.status === "active"))).catch((e) => setError(errMsg(e)));
  }, [own]);

  const load = useCallback(() => {
    if (!target) { setUnused([]); return; }
    access.loginUrls(Number(target)).then((r) => setUnused(r.links)).catch(() => setUnused([])); // refused while signed in as someone
  }, [target]);
  useEffect(load, [load]);
  useEffect(() => { if (!link && !unused.length) return; const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, [link, unused.length]);

  const name = own ? me.username : customers.find((c) => String(c.id) === target)?.username ?? "";
  const live = unused.filter((l) => expiry(l.expires_at, now) !== "Expired");
  const gone = link !== null && expiry(link.expires_at, now) === "Expired";

  async function create(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError(""); setNote(""); setLink(null);
    try {
      const r = await access.loginUrl(Number(target), Number(minutes));
      setNow(Date.now());
      setLink({ ...r, account: Number(target), who: name });
      load();
    } catch (err) { setError(errMsg(err)); } finally { setBusy(false); }
  }

  // without an id every unused link to the account goes
  async function remove(account: number, id?: string) {
    if (!id && !window.confirm(`Delete all unused login URLs for ${name}?`)) return;
    setBusy(true); setError(""); setNote("");
    try {
      const r = await access.deleteLoginUrls(account, id);
      setNote(r.deleted === 0 ? "Nothing to delete: it had already been used or had expired." : r.deleted === 1 ? "Login URL deleted. It no longer works." : `${r.deleted} login URLs deleted.`);
      if (!id || id === link?.id) setLink(null);
      load();
    } catch (err) { setError(errMsg(err)); } finally { setBusy(false); }
  }

  return (
    <form onSubmit={create} className="card space-y-3" aria-label="Login URL">
      <h2 className="text-lg font-semibold">Login URL</h2>
      <p className="text-sm text-slate-500 dark:text-slate-400">
        {own ? "An address that signs a browser in to your account without your password or two-factor code." : "An address that signs a browser in to a customer's account without their password."} It works once. Whoever opens it first is in, so share it with care.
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
        <div className="w-40">
          <label className="label" htmlFor="le">Expires after</label>
          <select id="le" className="input" value={minutes} onChange={(e) => setMinutes(e.target.value)}>
            {lifetimes.map(([m, text]) => <option key={m} value={m}>{text}</option>)}
          </select>
        </div>
        <button className="btn" disabled={busy}>{busy ? "Working…" : "Create login URL"}</button>
      </div>
      {minutes === "0" && <p className="text-sm text-amber-700 dark:text-amber-400">A URL that never expires stays usable until someone opens it or you delete it. Keep it as safe as a password.</p>}
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-slate-600 dark:text-slate-300">{note}</p>}
      {link && (gone ? <p className="text-sm text-slate-500" role="status">That login URL has expired. Create a new one.</p> : (
        <div className="space-y-2 rounded border border-sky-300 bg-sky-50 p-3 text-sm dark:border-sky-700 dark:bg-sky-950">
          <p className="font-medium" role="status">Login URL for {link.who} is ready. Copy it now: it is not shown again.</p>
          <div className="flex flex-wrap items-start gap-2">
            <code className="block min-w-0 flex-1 basis-60 select-all break-all rounded bg-white p-2 text-xs dark:bg-slate-900">{link.url}</code>
            <CopyButton value={link.url} className="btn" onFail={() => setError("Copying was blocked. Select the address and copy it.")} />
            <button type="button" className="btn-danger" disabled={busy} onClick={() => remove(link.account, link.id)}>Delete</button>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">{expiry(link.expires_at, now)}. The session it opens lasts 30 minutes and cannot change the password, two-factor or API tokens.{own && " To try it yourself, open it in a private window."}</p>
        </div>
      ))}
      {live.length > 0 && (
        <div className="space-y-2 text-sm">
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-medium">Unused login URLs you made for {name}</h3>
            <button type="button" className="btn-ghost shrink-0 whitespace-nowrap" disabled={busy} onClick={() => remove(Number(target))}>Delete all</button>
          </div>
          <ul className="divide-y divide-slate-200 rounded border border-slate-200 dark:divide-slate-700 dark:border-slate-700">
            {live.map((l) => (
              <li key={l.id} className="flex items-center justify-between gap-2 p-2">
                <span className="tabular-nums">{expiry(l.expires_at, now)}{l.id === link?.id && " (shown above)"}</span>
                <button type="button" className="btn-danger" disabled={busy} onClick={() => remove(Number(target), l.id)}>Delete</button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </form>
  );
}
