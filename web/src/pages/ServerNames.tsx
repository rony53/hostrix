// The server's host name and its two nameservers (administrators only).
import { FormEvent, useEffect, useState } from "react";
import { api4, ServerNamesInfo } from "../api4";
import ServerCert from "../components/ServerCert";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

export default function ServerNames() {
  const [info, setInfo] = useState<ServerNamesInfo | null>(null);
  const [form, setForm] = useState({ hostname: "", ns1: "", ns2: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);

  const show = (r: ServerNamesInfo) => { setInfo(r); setForm({ hostname: r.hostname, ns1: r.ns1, ns2: r.ns2 }); };
  useEffect(() => { api4.serverNames().then(show).catch((e) => setError(errMsg(e))); }, []);

  async function save(e: FormEvent) {
    e.preventDefault();
    if (!info) return;
    const host = form.hostname.trim().toLowerCase().replace(/\.$/, "");
    if (host !== info.hostname.toLowerCase() && !window.confirm(`Change this server's host name from ${info.hostname} to ${host}?`)) return;
    setBusy(true); setError(""); setSaved(false);
    try { show(await api4.saveServerNames(form)); setSaved(true); }
    catch (err) { setError(errMsg(err)); }
    finally { setBusy(false); }
  }

  const field = (key: keyof typeof form, label: string, placeholder: string, required: boolean, help: string) => (
    <div>
      <label className="label" htmlFor={key}>{label}</label>
      <input id={key} className="input" value={form[key]} placeholder={placeholder} required={required} spellCheck={false} autoCapitalize="none"
        aria-describedby={`${key}-help`} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />
      <p id={`${key}-help`} className="mt-1 text-xs text-slate-500">{help}</p>
    </div>
  );

  const example = info?.ns1 || "ns1.example.com";
  return (
    <div className="max-w-2xl space-y-4">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {saved && <p role="status" className="text-sm text-green-700 dark:text-green-400">Saved.</p>}
      {info && info.warnings.length > 0 && (
        <div role="alert" className="rounded border border-amber-400 bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-200">
          <p className="font-medium">Please check:</p>
          <ul className="list-disc pl-5">{info.warnings.map((w) => <li key={w} className="break-words">{w}</li>)}</ul>
        </div>
      )}
      <section className="card space-y-3">
        <h2 className="text-lg font-semibold">Server name and nameservers</h2>
        {!info ? <p className="text-sm text-slate-500">{error ? "Not available." : "Loading…"}</p> : (
          <form onSubmit={save} className="space-y-3">
            {field("hostname", "Server host name", "server.example.com", true, "The full name of this server. It changes the system host name. Certificates and mail settings stay as they are.")}
            {field("ns1", "Nameserver 1", "ns1.example.com", true, "Used by every DNS zone on this server.")}
            {field("ns2", "Nameserver 2", "ns2.example.com", false, "Optional, but most domain registrars ask for two.")}
            <button className="btn" disabled={busy}>{busy ? "Saving…" : "Save"}</button>
          </form>
        )}
      </section>
      {info && <ServerCert key={info.hostname} />}
      {info && (
        <section className="card space-y-2 text-sm">
          <h3 className="font-semibold">What you still have to do at your domain registrar</h3>
          <ol className="list-decimal space-y-1 pl-5">
            <li>Register your nameservers (also called glue records or child nameservers), for example <code>{example}</code>, with the address <code>{info.ip || "of this server"}</code>.</li>
            <li>For each domain, set its nameservers to the names above.</li>
            <li>At your server provider, set reverse DNS (PTR) for the server's address to the server host name.</li>
            <li>Allow port 53 (TCP and UDP) in your firewall.</li>
          </ol>
          {!info.dns_enabled && <p className="text-amber-600 dark:text-amber-400">DNS hosting is off. Turn it on from the DNS page.</p>}
        </section>
      )}
    </div>
  );
}
