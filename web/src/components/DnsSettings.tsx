// Administrator form for the server-wide DNS hosting settings.
import { FormEvent, useEffect, useState } from "react";
import { api4 } from "../api4";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
const fields = [
  ["dns.ip", "Server IPv4 address", "203.0.113.10", true],
  ["dns.ns1", "Primary nameserver", "ns1.example.com", true],
  ["dns.ns2", "Second nameserver (optional)", "ns2.example.com", false],
  ["dns.hostmaster", "Hostmaster e-mail", "admin@example.com", true],
  ["dns.ip6", "Server IPv6 address (optional)", "", false],
] as const;

export default function DnsSettings({ onSaved }: { onSaved: () => void }) {
  const [v, setV] = useState<Record<string, string> | null>(null);
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  useEffect(() => {
    api4.settings().then((r) => {
      const s: Record<string, string> = { "dns.enabled": r.settings["dns.enabled"] ?? "0" };
      for (const [k] of fields) s[k] = r.settings[k] ?? "";
      // suggest the address the administrator is using to reach the panel
      if (!s["dns.ip"] && /^\d{1,3}(\.\d{1,3}){3}$/.test(window.location.hostname)) s["dns.ip"] = window.location.hostname;
      setV(s); setOpen(s["dns.enabled"] !== "1");
    }).catch((e) => setError(errMsg(e)));
  }, []);

  async function save(enabled: boolean) {
    if (!v) return;
    setError(""); setNote("");
    try {
      const next = { ...v, "dns.enabled": enabled ? "1" : "0" };
      await api4.saveSettings(next);
      setV(next);
      setNote(enabled ? "DNS hosting is enabled. Zones are created for domains added from now on." : "DNS hosting is disabled.");
      onSaved();
    } catch (e) { setError(errMsg(e)); }
  }

  const enabled = v?.["dns.enabled"] === "1";
  return (
    <section className="card space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg font-semibold">DNS server settings <span className={`text-sm font-normal ${enabled ? "text-green-600" : "text-slate-500"}`}>{v ? (enabled ? "enabled" : "disabled") : ""}</span></h2>
        <button className="btn-ghost" onClick={() => setOpen((o) => !o)} aria-expanded={open}>{open ? "Hide" : "Edit"}</button>
      </div>
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}
      {open && v && (
        <form className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3" onSubmit={(e: FormEvent) => { e.preventDefault(); save(true); }}>
          {fields.map(([k, label, placeholder, required]) => (
            <div key={k}><label className="label" htmlFor={k}>{label}</label>
              <input id={k} className="input" value={v[k]} placeholder={placeholder} required={required} onChange={(e) => setV({ ...v, [k]: e.target.value.trim() })} /></div>
          ))}
          <div className="flex items-end gap-2"><button className="btn">{enabled ? "Save" : "Save and enable"}</button>
            {enabled && <button type="button" className="btn-ghost" onClick={() => save(false)}>Disable</button>}</div>
          <p className="text-sm text-slate-500 sm:col-span-2 lg:col-span-3">For public domains, register the nameservers at your domain registrar and point them to this server, and open port 53 (TCP and UDP).</p>
        </form>
      )}
    </section>
  );
}
