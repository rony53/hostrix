// Autoresponders and vacation messages. A vacation message has dates and replaces the
// autoresponder of the same address while it runs.
import { FormEvent, useState } from "react";
import { User } from "../api";
import { apiMail, MailFeatures, ReplyKind } from "../apiMail";
import MailPage, { DomainSelect, pick, Run } from "../components/MailPage";

export default function MailReplies({ me, kind, onMail }: { me: User; kind: ReplyKind; onMail: () => void }) {
  return <MailPage key={kind} me={me} onMail={onMail}>{(data, run, busy) => <Replies kind={kind} data={data} run={run} busy={busy} />}</MailPage>;
}

const today = () => new Date().toISOString().slice(0, 10); // the server compares dates in UTC

function Replies({ kind, data, run, busy }: { kind: ReplyKind; data: MailFeatures; run: Run; busy: boolean }) {
  const vacation = kind === "vacation";
  const blank = { domain: 0, local: "", subject: vacation ? "I am away" : "Thank you for your message", body: "", starts: today(), ends: "", interval: vacation ? 3 : 1 };
  const [f, setF] = useState(blank);
  const [editing, setEditing] = useState(false);
  const domain = pick(data.domains, f.domain);
  const d = data.domains.find((x) => x.id === domain)!;
  // replies belong to a mailbox or a forwarder
  const addresses = [...new Set([...d.mailboxes, ...data.forwarders.filter((x) => x.domain_id === domain).map((x) => x.local_part)])].sort();
  const local = addresses.includes(f.local) ? f.local : addresses[0] ?? "";
  const rows = data.replies.filter((r) => r.kind === kind);
  const what = vacation ? "Vacation message" : "Autoresponder";
  const reset = () => { setF(blank); setEditing(false); };

  async function save(e: FormEvent) {
    e.preventDefault();
    const exists = rows.some((r) => r.domain_id === domain && r.local_part === local);
    if (!editing && exists && !window.confirm(`${local}@${d.name} already has one. Replace it?`)) return;
    const ok = await run(() => apiMail.replySave(domain, kind, local, { subject: f.subject, body: f.body, interval_days: f.interval, ...(vacation ? { starts: f.starts, ends: f.ends } : {}) }), `${what} saved.`);
    if (ok) reset();
  }

  return (
    <>
      <section className="card space-y-3 text-sm">
        <h2 className="text-lg font-semibold">{editing ? "Change" : "Add"} {vacation ? "a vacation message" : "an autoresponder"}</h2>
        <p className="text-slate-500">{vacation ? "Sent between the two dates (UTC). It replaces the autoresponder of the address while it runs." : "Sent to people who write to the address."} Mailing lists, other automatic mail and spam are never answered.</p>
        <form onSubmit={save} className="space-y-2">
          <div className="grid gap-2 sm:grid-cols-2">
            <select aria-label="Address" className="input" value={local} disabled={editing} onChange={(e) => setF({ ...f, local: e.target.value })}>
              {addresses.length === 0 && <option value="">No mailbox or forwarder in this domain</option>}
              {addresses.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
            <DomainSelect domains={data.domains} value={domain} disabled={editing} at onChange={(id) => setF({ ...f, domain: id })} />
          </div>
          <input aria-label="Subject" className="input" placeholder="Subject" maxLength={200} value={f.subject} onChange={(e) => setF({ ...f, subject: e.target.value })} required />
          <textarea aria-label="Message" className="input min-h-32" placeholder="Message" maxLength={5000} value={f.body} onChange={(e) => setF({ ...f, body: e.target.value })} required />
          <div className="flex flex-wrap items-center gap-3">
            {vacation && <>
              <label className="flex items-center gap-2">From <input type="date" className="input w-auto" value={f.starts} onChange={(e) => setF({ ...f, starts: e.target.value })} required /></label>
              <label className="flex items-center gap-2">Until <input type="date" className="input w-auto" min={f.starts} value={f.ends} onChange={(e) => setF({ ...f, ends: e.target.value })} required /></label>
            </>}
            <label className="flex items-center gap-2">Answer the same person once every <input type="number" min={1} max={30} className="input w-20" value={f.interval} onChange={(e) => setF({ ...f, interval: Number(e.target.value) })} required /> days</label>
          </div>
          <div className="flex gap-2"><button className="btn" disabled={busy || !local}>Save</button>{editing && <button type="button" className="btn-ghost" onClick={reset}>Cancel</button>}</div>
        </form>
      </section>
      <section className="card overflow-x-auto text-sm">
        <h2 className="mb-2 text-lg font-semibold">{vacation ? "Vacation messages" : "Autoresponders"}</h2>
        {rows.length === 0 ? <p className="text-slate-500">None yet.</p> : (
          <table className="w-full"><thead><tr className="text-left text-slate-500"><th>Address</th><th>Subject</th>{vacation && <th>Dates</th>}<th /></tr></thead>
            <tbody>{rows.map((r) => (
              <tr key={r.domain_id + "/" + r.local_part} className="border-t border-slate-200 align-top dark:border-slate-700">
                <td className="py-1 pr-2 font-mono">{r.local_part}@{r.domain}</td><td className="pr-2">{r.subject}</td>
                {vacation && <td className="whitespace-nowrap pr-2">{r.starts} to {r.ends}{(r.ends ?? "") < today() && " (over)"}</td>}
                <td className="space-x-1 whitespace-nowrap text-right">
                  <button className="btn-ghost" onClick={() => { setEditing(true); setF({ domain: r.domain_id, local: r.local_part, subject: r.subject, body: r.body, starts: r.starts ?? today(), ends: r.ends ?? "", interval: r.interval_days }); window.scrollTo(0, 0); }}>edit</button>
                  <button className="btn-ghost text-red-600" disabled={busy} onClick={() => { if (window.confirm(`Delete the ${what.toLowerCase()} of ${r.local_part}@${r.domain}?`)) run(() => apiMail.replyDelete(r.domain_id, kind, r.local_part), "Deleted."); }}>delete</button></td></tr>))}</tbody></table>)}
      </section>
    </>
  );
}
