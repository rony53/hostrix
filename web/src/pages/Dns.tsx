import { FormEvent, useCallback, useEffect, useState } from "react";
import { User } from "../api";
import { api4, DNSRecord, Zone } from "../api4";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";
import DnsSettings from "../components/DnsSettings";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
const blank = { name: "", type: "A", content: "", ttl: 3600 };

export default function Dns({ me }: { me: User }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [zones, setZones] = useState<Zone[]>([]);
  const [meta, setMeta] = useState<{ enabled: boolean; nameservers: string[]; types: string[] }>({ enabled: true, nameservers: [], types: ["A"] });
  const [zid, setZid] = useState<number | null>(null);
  const [recs, setRecs] = useState<DNSRecord[]>([]);
  const [form, setForm] = useState(blank);
  const [editing, setEditing] = useState<number | null>(null);
  const [ds, setDs] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const ready = !manager || accountId !== undefined;

  const loadZones = useCallback(() => {
    if (!ready) return;
    api4.zones(accountId).then((r) => {
      setZones(r.zones); setMeta(r);
      setZid((c) => (c && r.zones.some((z) => z.id === c) ? c : r.zones[0]?.id ?? null));
    }).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);
  useEffect(loadZones, [loadZones]);
  const loadRecs = useCallback(() => {
    if (zid) api4.records(zid).then((r) => setRecs(r.records)).catch((e) => setError(errMsg(e)));
    else setRecs([]);
  }, [zid]);
  useEffect(loadRecs, [loadRecs]);

  const run = async (fn: () => Promise<unknown>, ok?: string) => {
    setError(""); setNote("");
    try { await fn(); if (ok) setNote(ok); loadZones(); loadRecs(); } catch (e) { setError(errMsg(e)); }
  };
  const zone = zones.find((z) => z.id === zid);

  async function save(e: FormEvent) {
    e.preventDefault();
    if (!zid) return;
    await run(async () => { await api4.recordSave(zid, editing, form); setForm(blank); setEditing(null); }, "Zone updated.");
  }

  return (
    <div className="space-y-6">
      {me.role === "admin" && <DnsSettings onSaved={loadZones} />}
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      {!meta.enabled && <p className="card text-sm">DNS hosting is not enabled. {me.role === "admin" ? "Fill in the settings above and press Save and enable." : "Ask your administrator to enable it."}</p>}
      {meta.enabled && zones.length === 0 && <p className="card text-sm">No zones yet. Zones are created for domains added after DNS hosting is enabled; remove and re-add an older domain to get one.</p>}
      {zones.length > 0 && (
        <section className="card space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <label className="text-sm">Zone <select className="input ml-2 w-auto" value={zid ?? ""} onChange={(e) => setZid(Number(e.target.value))}>{zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</select></label>
            {zone && <span className={`text-sm ${zone.status === "active" ? "text-green-600" : "text-amber-600"}`}>{zone.status}{zone.status_detail ? `: ${zone.status_detail}` : ""}</span>}
            <button className="btn-ghost" onClick={() => zid && run(() => api4.zoneSync(zid), "Zone re-published.")}>Re-publish</button>
            {zone && <button className="btn-ghost" onClick={() => run(async () => { const r = await api4.dnssec(zone.id, !zone.dnssec_enabled); setDs(r.ds ?? []); })}>{zone.dnssec_enabled ? "Disable DNSSEC" : "Enable DNSSEC"}</button>}
          </div>
          <p className="text-sm text-slate-500">Point your registrar's nameservers to: {meta.nameservers.filter(Boolean).join(", ") || "(not configured)"}</p>
          {zone?.dnssec_enabled && <div className="text-sm"><p>Add this DS record at your registrar:</p>{(ds.length ? ds : zone.ds_records?.split("\n") ?? []).map((x) => <code key={x} className="block break-all">{x}</code>)}</div>}

          <form onSubmit={save} className="grid gap-2 sm:grid-cols-5" aria-label="DNS record">
            <input aria-label="Name" className="input" placeholder="@ or www" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
            <select aria-label="Type" className="input" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}>{meta.types.map((t) => <option key={t}>{t}</option>)}</select>
            <input aria-label="Content" className="input sm:col-span-2" placeholder="value" value={form.content} onChange={(e) => setForm({ ...form, content: e.target.value })} required />
            <div className="flex gap-2"><input aria-label="TTL" type="number" min={60} max={86400} className="input w-24" value={form.ttl} onChange={(e) => setForm({ ...form, ttl: Number(e.target.value) })} />
              <button className="btn">{editing ? "Save" : "Add"}</button>{editing && <button type="button" className="btn-ghost" onClick={() => { setEditing(null); setForm(blank); }}>Cancel</button>}</div>
          </form>
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th>Name</th><th>Type</th><th>Content</th><th>TTL</th><th /></tr></thead>
            <tbody>{recs.map((r) => (
              <tr key={r.id} className="border-t border-slate-200 dark:border-slate-700">
                <td className="py-1 font-mono">{r.name}</td><td>{r.type}</td><td className="break-all font-mono">{r.content}</td><td>{r.ttl}</td>
                <td className="space-x-1 text-right">{r.managed_by === "system" ? <span className="text-xs text-slate-500">managed</span> : <>
                  <button className="btn-ghost" onClick={() => { setEditing(r.id); setForm({ name: r.name, type: r.type, content: r.content, ttl: r.ttl }); }}>edit</button>
                  <button className="btn-ghost text-red-600" onClick={() => zid && run(() => api4.recordDelete(zid, r.id))}>delete</button></>}</td></tr>))}
            </tbody></table>
        </section>)}
    </div>
  );
}
