import { FormEvent, useEffect, useState } from "react";
import { User } from "../api";
import { access, ApiToken } from "../apiAccess";
import CopyButton from "../components/CopyButton";
import LoginLinkCard from "../components/LoginLinkCard";

export default function ApiAccess({ me, onDocs }: { me: User; onDocs: () => void }) {
  const provider = me.role !== "user";
  const [tokens, setTokens] = useState<ApiToken[]>([]);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [write, setWrite] = useState(false);
  const [login, setLogin] = useState(false);
  const [days, setDays] = useState("90");
  const [created, setCreated] = useState("");
  const [revealed, setRevealed] = useState<{ id: number; token: string } | null>(null); // only when copying was blocked
  const fail = (e: unknown) => setError(e instanceof Error ? e.message : "failed");

  const run = async (fn: () => Promise<void>) => { setError(""); try { await fn(); } catch (e) { setError(e instanceof Error ? e.message : "failed"); } };
  const load = () => access.tokens().then((r) => setTokens(r.tokens)).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  const create = (e: FormEvent) => {
    e.preventDefault();
    return run(async () => {
      const scopes = ["read", ...(write ? ["write"] : []), ...(login ? ["login"] : [])];
      const r = await access.createToken(name, scopes, Number(days) || 0);
      setCreated(r.token); setName(""); await load();
    });
  };
  const remove = (t: ApiToken) => {
    if (!window.confirm(`Delete the token "${t.name}"? Programs and assistants using it stop working.`)) return;
    return run(async () => { await access.deleteToken(t.id); setCreated(""); setRevealed(null); await load(); });
  };

  const mcpUrl = `${window.location.origin}/mcp`;
  const shown = created || "hx_YOUR_TOKEN";
  const code = "block overflow-x-auto whitespace-pre rounded bg-slate-100 p-2 text-xs dark:bg-slate-900";

  return (
    <div className="max-w-3xl space-y-6">
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      <p className="text-sm">What the API and the MCP server can do: <button className="text-sky-700 underline dark:text-sky-300" onClick={onDocs}>read the API documentation</button>.</p>

      <form onSubmit={create} className="card space-y-3" aria-label="Create API token">
        <h2 className="text-lg font-semibold">New API token</h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">A token lets a program or an AI assistant work with your account without your password.</p>
        <div className="grid gap-3 sm:grid-cols-2">
          <div><label className="label" htmlFor="tn">Name</label><input id="tn" className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={60} required /></div>
          <div><label className="label" htmlFor="td">Expires after (days, 0 = never)</label><input id="td" className="input" type="number" min={0} max={3650} value={days} onChange={(e) => setDays(e.target.value)} /></div>
        </div>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked disabled /> Read: see settings, usage and files</label>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={write} onChange={(e) => setWrite(e.target.checked)} /> Write: create, change and delete</label>
        {provider && <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={login} onChange={(e) => setLogin(e.target.checked)} /> Login links: sign in to customer accounts (for billing systems)</label>}
        <button className="btn">Create token</button>
        {created && (
          <div role="status" className="space-y-2 rounded border border-amber-400 bg-amber-50 p-3 text-sm dark:bg-amber-950">
            <p className="font-medium">Your new token is ready. You can also copy it later from the list below.</p>
            <div className="flex items-center gap-2">
              <code className={`${code} min-w-0 flex-1 select-all`}>{created}</code>
              <CopyButton value={created} className="btn" onFail={() => setError("Copying was blocked. Select the token and copy it.")} />
            </div>
          </div>
        )}
      </form>

      <div className="card overflow-x-auto p-0">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="p-3">Name</th><th className="p-3">Token</th><th className="p-3">Rights</th><th className="p-3">Expires</th><th className="p-3">Last used</th><th className="p-3" /></tr></thead>
          <tbody>
            {tokens.length === 0 && <tr><td className="p-3 text-slate-500" colSpan={6}>No tokens yet.</td></tr>}
            {tokens.map((t) => (
              <tr key={t.id} className="border-t border-slate-200 dark:border-slate-700">
                <td className="p-3 font-medium">{t.name}</td>
                <td className="p-3 font-mono">
                  <div className="flex items-center gap-2">
                    <span className="whitespace-nowrap">{t.prefix}…</span>
                    {t.can_copy
                      ? <CopyButton className="btn-ghost font-sans" value={async () => (await access.revealToken(t.id)).token} onFail={(token) => setRevealed({ id: t.id, token })} onError={fail} />
                      : <span className="font-sans text-xs text-slate-500" title="Made before copies were kept. Create a new token to be able to copy it.">no copy kept</span>}
                  </div>
                  {revealed?.id === t.id && <code className="mt-2 block select-all break-all text-xs">{revealed.token}</code>}
                </td>
                <td className="p-3">{(JSON.parse(t.scopes) as string[]).join(", ")}</td>
                <td className="p-3">{t.expires_at ? t.expires_at.slice(0, 10) : "never"}</td>
                <td className="p-3">{t.last_used_at ? t.last_used_at.slice(0, 10) : "—"}</td>
                <td className="p-3 text-right"><button className="btn-danger" onClick={() => remove(t)}>Delete</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <LoginLinkCard me={me} />

      <section className="card space-y-3" aria-labelledby="mcp">
        <h2 id="mcp" className="text-lg font-semibold">Connect an AI assistant (MCP)</h2>
        <p className="text-sm">The panel is an MCP server. An assistant connected to it can do what the token allows. The panel needs a trusted certificate, so use its host name.</p>
        <p className="text-sm font-medium">Claude Code</p>
        <code className={code}>{`claude mcp add --transport http hostrix ${mcpUrl} --header "Authorization: Bearer ${shown}"`}</code>
        <p className="text-sm font-medium">Other MCP clients (Streamable HTTP)</p>
        <code className={code}>{JSON.stringify({ mcpServers: { hostrix: { type: "http", url: mcpUrl, headers: { Authorization: `Bearer ${shown}` } } } }, null, 2)}</code>
        <p className="text-sm font-medium">REST API</p>
        <code className={code}>{`curl -H "Authorization: Bearer ${shown}" ${window.location.origin}/api/v1/auth/me`}</code>
      </section>
    </div>
  );
}
