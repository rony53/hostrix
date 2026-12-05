// Forwarders and mailing lists: both send mail for one address on to others.
import { FormEvent, useState } from "react";
import { User } from "../api";
import { apiMail, MailFeatures, splitAddresses } from "../apiMail";
import MailPage, { DomainSelect, pick, Run } from "../components/MailPage";

type Kind = "forwarders" | "lists";

export default function MailRouting({ me, kind, onMail }: { me: User; kind: Kind; onMail: () => void }) {
  return <MailPage key={kind} me={me} onMail={onMail}>{(data, run, busy) => <Routes kind={kind} data={data} run={run} busy={busy} />}</MailPage>;
}

function Routes({ kind, data, run, busy }: { kind: Kind; data: MailFeatures; run: Run; busy: boolean }) {
  const list = kind === "lists";
  const blank = { domain: 0, local: "", to: "", keep: true, restricted: true };
  const [f, setF] = useState(blank);
  const [editing, setEditing] = useState(false);
  const domain = pick(data.domains, f.domain);
  const rows = list
    ? data.lists.map((x) => ({ ...x, to: x.members, flag: x.restricted }))
    : data.forwarders.map((x) => ({ ...x, to: x.destinations, flag: x.keep_copy }));
  const reset = () => { setF(blank); setEditing(false); };

  async function save(e: FormEvent) {
    e.preventDefault();
    const local = f.local.trim().toLowerCase(), to = splitAddresses(f.to);
    const exists = rows.some((r) => r.domain_id === domain && r.local_part === local);
    if (!editing && exists && !window.confirm(`${local} is already set up. Replace it?`)) return;
    const ok = await run(() => list
      ? apiMail.listSave(domain, local, { members: to, restricted: f.restricted })
      : apiMail.forwarderSave(domain, local, { destinations: to, keep_copy: f.keep }), list ? "Mailing list saved." : "Forwarder saved.");
    if (ok) reset();
  }

  return (
    <>
      <section className="card space-y-3 text-sm">
        <h2 className="text-lg font-semibold">{editing ? "Change" : "Add"} {list ? "a mailing list" : "a forwarder"}</h2>
        <p className="text-slate-500">{list
          ? "Mail to the list address is delivered to every member."
          : "Mail to the address is sent on to other addresses. Some providers treat forwarded mail from outside as suspicious, because it arrives from this server and not from the sender's."}</p>
        <form onSubmit={save} className="space-y-2">
          <div className="grid gap-2 sm:grid-cols-2">
            <input aria-label="Address name" className="input" placeholder={list ? "team" : "sales"} value={f.local} disabled={editing} onChange={(e) => setF({ ...f, local: e.target.value })} required />
            <DomainSelect domains={data.domains} value={domain} disabled={editing} at onChange={(id) => setF({ ...f, domain: id })} />
          </div>
          <textarea aria-label={list ? "Members" : "Forward to"} className="input min-h-24 font-mono" placeholder={`${list ? "Members" : "Forward to"}: one address per line`} value={f.to} onChange={(e) => setF({ ...f, to: e.target.value })} required />
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={list ? f.restricted : f.keep} onChange={(e) => setF(list ? { ...f, restricted: e.target.checked } : { ...f, keep: e.target.checked })} />
            {list ? "Only people signed in to this mail server may write to the list (recommended)" : "Also keep a copy in the mailbox of this address, if there is one"}
          </label>
          <div className="flex gap-2"><button className="btn" disabled={busy}>Save</button>{editing && <button type="button" className="btn-ghost" onClick={reset}>Cancel</button>}</div>
        </form>
      </section>
      <section className="card overflow-x-auto text-sm">
        <h2 className="mb-2 text-lg font-semibold">{list ? "Mailing lists" : "Forwarders"}</h2>
        {rows.length === 0 ? <p className="text-slate-500">None yet.</p> : (
          <table className="w-full"><thead><tr className="text-left text-slate-500"><th>Address</th><th>{list ? "Members" : "Goes to"}</th><th>{list ? "Who may write" : "Copy kept"}</th><th /></tr></thead>
            <tbody>{rows.map((r) => (
              <tr key={r.domain_id + "/" + r.local_part} className="border-t border-slate-200 align-top dark:border-slate-700">
                <td className="py-1 pr-2 font-mono">{r.local_part}@{r.domain}</td>
                <td className="break-all pr-2 font-mono">{r.to.slice(0, 5).join(", ")}{r.to.length > 5 && ` and ${r.to.length - 5} more`}</td>
                <td className="pr-2">{list ? (r.flag ? "signed-in senders" : "anyone") : (r.flag ? "yes" : "no")}</td>
                <td className="space-x-1 whitespace-nowrap text-right">
                  <button className="btn-ghost" onClick={() => { setEditing(true); setF({ domain: r.domain_id, local: r.local_part, to: r.to.join("\n"), keep: r.flag, restricted: r.flag }); window.scrollTo(0, 0); }}>edit</button>
                  <button className="btn-ghost text-red-600" disabled={busy} onClick={() => { if (window.confirm(`Delete ${r.local_part}@${r.domain}?`)) run(() => (list ? apiMail.listDelete : apiMail.forwarderDelete)(r.domain_id, r.local_part), "Deleted."); }}>delete</button></td></tr>))}</tbody></table>)}
      </section>
    </>
  );
}
