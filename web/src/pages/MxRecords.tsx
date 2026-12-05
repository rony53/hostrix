// The MX records of a zone say which server receives a domain's mail. They are ordinary DNS records.
import { FormEvent, useCallback, useEffect, useState } from "react";
import { User } from "../api";
import { api4, DNSRecord, Zone } from "../api4";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
const blank = { name: "@", priority: 10, server: "" };

export default function MxRecords({ me }: { me: User }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [zones, setZones] = useState<Zone[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [zid, setZid] = useState<number | null>(null);
  const [recs, setRecs] = useState<DNSRecord[]>([]);
  const [f, setF] = useState(blank);
  const [editing, setEditing] = useState<number | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const ready = !manager || accountId !== undefined;

  useEffect(() => {
    if (!ready) return;
    api4.zones(accountId).then((r) => {
      setZones(r.zones); setEnabled(r.enabled);
      setZid((c) => (c && r.zones.some((z) => z.id === c) ? c : r.zones[0]?.id ?? null));
    }).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);
  const load = useCallback(() => {
    if (zid) api4.records(zid).then((r) => setRecs(r.records.filter((x) => x.type === "MX"))).catch((e) => setError(errMsg(e)));
  }, [zid]);
  useEffect(() => { setRecs([]); setEditing(null); setF(blank); load(); }, [load]);

  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setError(""); setNote("");
    try { await fn(); setNote(ok); load(); return true; } catch (e) { setError(errMsg(e)); return false; }
  };

  async function save(e: FormEvent) {
    e.preventDefault();
    if (!zid) return;
    const old = recs.find((r) => r.id === editing);
    const body = { name: f.name.trim(), type: "MX", content: `${f.priority} ${f.server.trim()}`, ttl: old?.ttl ?? 3600 };
    if (await run(() => api4.recordSave(zid, editing, body), "MX record saved.")) { setF(blank); setEditing(null); }
  }

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      {!enabled && <p className="card text-sm">DNS hosting is not enabled on this server. Change the MX records where the domain's DNS is hosted.</p>}
      {enabled && zones.length === 0 && <p className="card text-sm">No DNS zones yet.</p>}
      {enabled && zones.length > 0 && (
        <section className="card space-y-3 overflow-x-auto text-sm">
          <h2 className="text-lg font-semibold">MX records</h2>
          <p className="text-slate-500">They say which server receives the domain's mail; the lowest priority number is tried first. To receive mail elsewhere (for example at Google or Microsoft), enter their servers here.</p>
          <label className="flex items-center gap-2">Domain <select className="input w-auto" value={zid ?? ""} onChange={(e) => setZid(Number(e.target.value))}>{zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</select></label>
          <form onSubmit={save} className="grid gap-2 sm:grid-cols-4" aria-label="MX record">
            <input aria-label="Name" className="input" placeholder="@" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required />
            <input aria-label="Priority" type="number" min={0} max={65535} className="input" value={f.priority} onChange={(e) => setF({ ...f, priority: Number(e.target.value) })} required />
            <input aria-label="Mail server" className="input" placeholder="mail.example.com" value={f.server} onChange={(e) => setF({ ...f, server: e.target.value })} required />
            <div className="flex gap-2"><button className="btn">{editing ? "Save" : "Add"}</button>{editing && <button type="button" className="btn-ghost" onClick={() => { setEditing(null); setF(blank); }}>Cancel</button>}</div>
          </form>
          <table className="w-full"><thead><tr className="text-left text-slate-500"><th>Name</th><th>Priority</th><th>Mail server</th><th /></tr></thead>
            <tbody>{recs.map((r) => {
              const [priority, server] = r.content.split(" ");
              return (
                <tr key={r.id} className="border-t border-slate-200 dark:border-slate-700">
                  <td className="py-1 font-mono">{r.name}</td><td>{priority}</td><td className="break-all font-mono">{server}</td>
                  <td className="space-x-1 whitespace-nowrap text-right">{r.managed_by === "system" ? <span className="text-xs text-slate-500">managed by the panel</span> : <>
                    <button className="btn-ghost" onClick={() => { setEditing(r.id); setF({ name: r.name, priority: Number(priority), server }); }}>edit</button>
                    <button className="btn-ghost text-red-600" onClick={() => { if (zid && window.confirm(`Delete the MX record ${r.content}?`)) run(() => api4.recordDelete(zid, r.id), "MX record deleted."); }}>delete</button></>}</td></tr>);
            })}</tbody></table>
          {recs.length === 0 && <p className="text-slate-500">This zone has no MX records.</p>}
        </section>)}
    </div>
  );
}
