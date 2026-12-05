// Switch the web firewall on or off for each website.
import { useCallback, useEffect, useRef, useState } from "react";
import { User } from "../api";
import { waf, WafList } from "../apiWaf";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";
import { Block, outline, outlineDanger, PageHead, panel } from "../components/DbUi";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

const serverState = {
  off: "The web firewall is installed but switched off for the whole server, so no website is checked right now. Your choices below apply when it is switched on.",
  detect: "The web firewall is watching: it records attacks on protected websites but does not block them yet.",
  block: "The web firewall is blocking attacks on protected websites.",
};

export default function ModSecurity({ me, onServerProtection }: { me: User; onServerProtection?: () => void }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const [data, setData] = useState<WafList | null>(null);
  const [busy, setBusy] = useState<number>();
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const ready = !manager || accountId !== undefined;
  const asked = useRef<number>(); // an answer for the account chosen before must not be shown

  const load = useCallback(() => {
    if (!ready) return;
    asked.current = accountId;
    waf.list(accountId)
      .then((r) => { if (asked.current === accountId) setData(r); })
      .catch((e) => { if (asked.current === accountId) setError(errMsg(e)); });
  }, [accountId, ready]);
  useEffect(() => { setData(null); setError(""); setNote(""); load(); }, [load]);

  async function change(id: number, name: string, enabled: boolean) {
    if (!enabled && !window.confirm(`Switch the web firewall off for ${name}? Its pages will no longer be checked for attacks.`)) return;
    setBusy(id); setError(""); setNote("");
    try { await waf.set(id, enabled); setNote(`The web firewall is now ${enabled ? "on" : "off"} for ${name}.`); load(); }
    catch (e) { setError(errMsg(e)); }
    finally { setBusy(undefined); }
  }

  return (
    <div className="space-y-6">
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      <PageHead title="ModSecurity" />
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      {data && (
        <p className="rounded border border-slate-300 p-3 text-sm dark:border-slate-700">
          {data.installed ? serverState[data.mode] : "The web firewall is not installed on this server, so no website is checked."}
          {onServerProtection
            ? <> <button className="text-sky-700 underline dark:text-sky-300" onClick={onServerProtection}>{data.installed ? "Change this for the whole server" : "Install it"}</button></>
            : (!data.installed || data.mode !== "block") && " Your hosting provider manages this."}
        </p>
      )}
      <Block title="Websites" text="The web firewall checks each request for attacks such as SQL injection and cross-site scripting. If it refuses something your website needs, you can switch it off for that website.">
        <div className={panel}>
          <table className="w-full text-sm">
            <thead><tr className="border-b border-slate-200 text-left text-xs text-slate-500 dark:border-slate-700"><th className="p-3">Website</th><th className="p-3">Web firewall</th><th className="p-3 text-right">Action</th></tr></thead>
            <tbody>
              {data?.domains.map((d) => (
                <tr key={d.id} className="border-b border-slate-200 last:border-0 dark:border-slate-700">
                  <td className="break-all p-3">{d.name}{!!d.aliases?.length && <span className="block text-xs text-slate-500">also {d.aliases.join(", ")}</span>}</td>
                  <td className="p-3">{!data.installed ? "Not installed" : d.enabled ? "On" : <span className="text-amber-700 dark:text-amber-400">Off</span>}</td>
                  <td className="whitespace-nowrap p-3 text-right">
                    <button className={d.enabled ? outlineDanger : outline} disabled={busy !== undefined || (!data.installed && d.enabled)}
                      aria-label={`Switch ${d.enabled ? "off" : "on"} for ${d.name}`} onClick={() => change(d.id, d.name, !d.enabled)}>
                      {busy === d.id ? "Applying…" : d.enabled ? "Switch off" : "Switch on"}
                    </button>
                  </td>
                </tr>))}
              {!data && !error && <tr><td colSpan={3} className="p-3 text-slate-500">{ready ? "Loading…" : "Choose a customer account."}</td></tr>}
              {data?.domains.length === 0 && <tr><td colSpan={3} className="p-3 text-slate-500">No websites yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </Block>
    </div>
  );
}
