import { FormEvent, useCallback, useEffect, useState } from "react";
import { User } from "../api";
import { api4, CronJob } from "../api4";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";
import { Block, outline, outlineDanger, PageHead, panel } from "../components/DbUi";
import Modal from "../components/Modal";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
const presets: [string, string][] = [
  ["* * * * *", "Every minute"], ["*/5 * * * *", "Every 5 minutes"], ["*/15 * * * *", "Every 15 minutes"], ["0 * * * *", "Every hour"],
  ["0 0 * * *", "Every day at midnight"], ["0 0 * * 0", "Every Sunday"], ["0 0 1 * *", "First day of the month"],
];
const parts = ["Minute", "Hour", "Day", "Month", "Weekday"];

function JobForm({ job, submit, label, onCancel }: { job?: CronJob; submit: (schedule: string, command: string) => Promise<boolean>; label: string; onCancel?: () => void }) {
  const [fields, setFields] = useState(() => (job?.schedule ?? "0 0 * * *").split(" "));
  const [command, setCommand] = useState(job?.command ?? "");
  const schedule = fields.map((f) => f.trim()).join(" ");
  async function save(e: FormEvent) {
    e.preventDefault();
    if (await submit(schedule, command) && !job) setCommand("");
  }
  return (
    <form onSubmit={save} className="space-y-3">
      <div><label className="label" htmlFor="preset">Common schedules</label>
        <select id="preset" className="input !w-auto" value={presets.some(([v]) => v === schedule) ? schedule : ""} onChange={(e) => e.target.value && setFields(e.target.value.split(" "))}>
          <option value="">Custom</option>{presets.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>
      <div className="grid grid-cols-5 gap-2">
        {parts.map((p, i) => (
          <div key={p}><label className="label" htmlFor={"cron-" + i}>{p}</label>
            <input id={"cron-" + i} className="input font-mono" value={fields[i] ?? ""} onChange={(e) => setFields((f) => f.map((v, n) => (n === i ? e.target.value.replace(/\s/g, "") : v)))} required /></div>
        ))}
      </div>
      <div><label className="label" htmlFor="cron-cmd">Command</label>
        <input id="cron-cmd" className="input font-mono" value={command} onChange={(e) => setCommand(e.target.value)} placeholder="php ~/domains/example.com/public_html/cron.php" maxLength={1000} required /></div>
      <div className="flex justify-end gap-2">
        {onCancel && <button type="button" className="btn-ghost" onClick={onCancel}>Cancel</button>}
        <button className="btn">{label}</button>
      </div>
    </form>
  );
}

export default function Cron({ me }: { me: User }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [jobs, setJobs] = useState<CronJob[]>([]);
  const [limit, setLimit] = useState(0);
  const [editing, setEditing] = useState<CronJob | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const ready = !manager || accountId !== undefined;

  const load = useCallback(() => {
    if (!ready) return;
    api4.cron(accountId).then((r) => { setJobs(r.jobs); setLimit(r.max_jobs); }).catch((e) => setError(errMsg(e)));
  }, [accountId, ready]);
  useEffect(load, [load]);

  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setError(""); setNote("");
    try { await fn(); setNote(ok); load(); return true; } catch (e) { setError(errMsg(e)); return false; }
  };

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      <PageHead title="Cron Jobs" />
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      <Block title="Scheduled Jobs" text={`Commands run as your own user. Output goes to logs/cron-<number>.log in your home. ${limit ? `${jobs.length} of ${limit} used.` : ""}`}>
        <div className={panel}>
          <table className="w-full text-sm">
            <thead><tr className="border-b border-slate-200 text-left text-xs text-slate-500 dark:border-slate-700"><th className="p-3">#</th><th className="p-3">Schedule</th><th className="p-3">Command</th><th className="p-3">State</th><th className="p-3 text-right">Actions</th></tr></thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.id} className="border-b border-slate-200 last:border-0 dark:border-slate-700">
                  <td className="p-3">{j.id}</td><td className="whitespace-nowrap p-3 font-mono">{j.schedule}</td><td className="break-all p-3 font-mono text-xs">{j.command}</td>
                  <td className="p-3">{j.enabled ? "active" : "paused"}</td>
                  <td className="space-x-1 whitespace-nowrap p-3 text-right">
                    <button className={outline} onClick={() => setEditing(j)}>Edit</button>
                    <button className={outline} onClick={() => run(() => api4.cronUpdate(j.id, { enabled: !j.enabled }), j.enabled ? "Job paused." : "Job resumed.")}>{j.enabled ? "Pause" : "Resume"}</button>
                    <button className={outlineDanger} onClick={() => { if (window.confirm("Delete this job?")) run(() => api4.cronDelete(j.id), "Job deleted."); }}>Delete</button>
                  </td>
                </tr>))}
              {jobs.length === 0 && <tr><td colSpan={5} className="p-3 text-slate-500">No scheduled jobs yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </Block>
      <Block title="Create Cron Job" text="Times are in the server's time zone. * means every value; */5 means every fifth.">
        <div className="card"><JobForm label="Create job" submit={(s, c) => run(() => api4.cronCreate(s, c, accountId), "Job created.")} /></div>
      </Block>
      {editing && (
        <Modal wide title={`Edit job ${editing.id}`} onClose={() => setEditing(null)}>
          <JobForm job={editing} label="Save job" onCancel={() => setEditing(null)}
            submit={async (s, c) => { const ok = await run(() => api4.cronUpdate(editing.id, { schedule: s, command: c }), "Job saved."); setEditing(null); return ok; }} />
        </Modal>
      )}
    </div>
  );
}
