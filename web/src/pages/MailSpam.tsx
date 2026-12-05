import { FormEvent, useState } from "react";
import { User } from "../api";
import { apiMail, FeatureDomain, MailFeatures, Spam, splitAddresses } from "../apiMail";
import MailPage, { DomainSelect, pick, Run } from "../components/MailPage";

export default function MailSpam({ me, onMail }: { me: User; onMail: () => void }) {
  return <MailPage me={me} onMail={onMail}>{(data, run, busy) => <Filters data={data} run={run} busy={busy} />}</MailPage>;
}

function Filters({ data, run, busy }: { data: MailFeatures; run: Run; busy: boolean }) {
  const [chosen, setChosen] = useState(0);
  const domain = pick(data.domains, chosen);
  return (
    <section className="card space-y-3 text-sm">
      <h2 className="text-lg font-semibold">SPAM filter</h2>
      <div className="max-w-sm"><DomainSelect domains={data.domains} value={domain} onChange={setChosen} /></div>
      <Filter key={domain} domain={data.domains.find((d) => d.id === domain)!} saved={data.spam.find((s) => s.domain_id === domain)} run={run} busy={busy} />
    </section>
  );
}

function Filter({ domain, saved, run, busy }: { domain: FeatureDomain; saved?: Spam; run: Run; busy: boolean }) {
  const [f, setF] = useState({ action: saved?.action ?? "off", level: saved?.level ?? 6, allow: (saved?.allow ?? []).join("\n"), block: (saved?.block ?? []).join("\n") });
  async function save(e: FormEvent) {
    e.preventDefault();
    if (f.action === "delete" && saved?.action !== "delete" && !window.confirm("Deleted spam cannot be recovered, also when a good message was mistaken for spam. Continue?")) return;
    await run(() => apiMail.spamSave(domain.id, { action: f.action, level: f.level, allow: splitAddresses(f.allow), block: splitAddresses(f.block) }), "Filter saved.");
  }
  return (
    <form onSubmit={save} className="space-y-3">
      <p className="text-slate-500">Applies to every mailbox of {domain.name}.</p>
      <label className="block">What happens to spam
        <select className="input mt-1 block max-w-sm" value={f.action} onChange={(e) => setF({ ...f, action: e.target.value as Spam["action"] })}>
          <option value="off">Nothing: deliver to the inbox</option>
          <option value="junk">Move it to the Junk folder (recommended)</option>
          <option value="delete">Delete it</option>
        </select></label>
      {f.action !== "off" && <>
        <label className="block">Spam score from which a message counts as spam: <strong>{f.level}</strong>
          <input type="range" min={2} max={14} className="block w-full max-w-md" value={f.level} onChange={(e) => setF({ ...f, level: Number(e.target.value) })} />
          <span className="text-slate-500">Lower catches more, and also more good mail by mistake.</span></label>
        <div className="grid gap-3 sm:grid-cols-2">
          <label>Never spam<textarea className="input mt-1 min-h-24 font-mono" placeholder={"friend@example.com\n@partner.com"} value={f.allow} onChange={(e) => setF({ ...f, allow: e.target.value })} /></label>
          <label>Always spam<textarea className="input mt-1 min-h-24 font-mono" placeholder={"seller@example.com\n@bad.com"} value={f.block} onChange={(e) => setF({ ...f, block: e.target.value })} /></label>
        </div>
        <p className="text-slate-500">One address or @domain per line. The sender shown in a message can be forged.</p>
        {domain.mailboxes.length === 0 && <p className="text-amber-600 dark:text-amber-400">This domain has no mailboxes yet; the filter works once it has one.</p>}
      </>}
      <button className="btn" disabled={busy}>Save filter</button>
    </form>
  );
}
