// "Create Database": one step that makes the database, a user and the grant between them.
// Simple mode needs only a name (the user gets the same name and a generated password);
// advanced mode lets the user name and password be chosen.
import { FormEvent, ReactNode, useState } from "react";
import { api4 } from "../api4";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");

export function generatePassword(length = 20): string {
  const chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%+-=?@_";
  const limit = 256 - (256 % chars.length); // reject the tail so every character is equally likely
  let out = "";
  while (out.length < length) {
    for (const b of crypto.getRandomValues(new Uint8Array(length))) {
      if (b < limit && out.length < length) out += chars[b % chars.length];
    }
  }
  return out;
}

function Field({ id, label, before, after, children }: { id: string; label: string; before: ReactNode; after?: ReactNode; children: ReactNode }) {
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-sm">{label}</label>
      <div className="flex overflow-hidden rounded border border-slate-300 bg-white focus-within:border-sky-600 dark:border-slate-600 dark:bg-slate-900">
        <div className="flex items-center border-r border-slate-200 px-3 text-sm text-slate-600 dark:border-slate-700 dark:text-slate-300">{before}</div>
        {children}
        {after && <div className="flex items-center border-l border-slate-200 px-3 dark:border-slate-700">{after}</div>}
      </div>
    </div>
  );
}

const input = "min-w-0 flex-1 bg-transparent px-3 py-2.5 text-sm outline-none";
const namePattern = "[a-z0-9_]{1,40}";
const nameHint = "lowercase letters, digits or underscores";

export default function CreateDatabase({ prefix, accountId, onCreated }: { prefix: string; accountId?: number; onCreated: () => void }) {
  const [name, setName] = useState("");
  const [user, setUser] = useState("");
  const [password, setPassword] = useState(() => generatePassword());
  const [show, setShow] = useState(false);
  const [advanced, setAdvanced] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState<{ database: string; user: string; password: string } | null>(null);

  async function create(e: FormEvent) {
    e.preventDefault(); setError(""); setDone(null);
    const userName = advanced && user ? user : name;
    const secret = advanced ? password : generatePassword();
    if (secret.length < 12) { setError("The password needs at least 12 characters."); return; }
    setBusy(true);
    let dbId: number | undefined, userId: number | undefined;
    try {
      dbId = (await api4.dbCreate(name, accountId)).database.id;
      userId = (await api4.dbUserCreate(userName, secret, accountId)).user.id;
      await api4.dbGrants(userId, [{ database_id: dbId, privileges: ["ALL"] }]);
      setDone({ database: prefix + name, user: prefix + userName, password: secret });
      setName(""); setUser(""); setPassword(generatePassword()); setShow(false);
    } catch (err) {
      // leave nothing half-made behind
      if (userId !== undefined) await api4.dbUserDelete(userId).catch(() => undefined);
      if (dbId !== undefined) await api4.dbDelete(dbId).catch(() => undefined);
      setError(errMsg(err));
    } finally {
      setBusy(false); onCreated();
    }
  }

  return (
    <section className="space-y-3" aria-labelledby="newdb">
      <h2 id="newdb" className="text-lg font-semibold">Create Database</h2>
      <p className="text-sm text-slate-600 dark:text-slate-300">
        You can choose between the simple and advanced database creation forms. The advanced form offers more control,
        allowing you to create a database with a distinct username and manually set password.
      </p>
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {done && (
        <div role="status" className="rounded border border-green-500 bg-green-50 p-3 text-sm text-green-900 dark:bg-green-950 dark:text-green-200">
          <p className="mb-1 font-medium">Database created. Save these details now; the password is not shown again.</p>
          <p>Database: <code>{done.database}</code></p>
          <p>User name: <code>{done.user}</code></p>
          <p>Password: <code className="break-all">{done.password}</code></p>
          <p>Host: <code>localhost</code></p>
          <button type="button" className="btn-ghost mt-2" onClick={() => setDone(null)}>I have saved it</button>
        </div>
      )}
      <form onSubmit={create} className="space-y-3">
        <Field id="db-name" label="Database Name" before={prefix}>
          <input id="db-name" className={input} value={name} onChange={(e) => setName(e.target.value.toLowerCase())} pattern={namePattern} title={nameHint} required />
        </Field>
        {!advanced && <p className="!mt-1 text-xs text-slate-500">A user with the same name and a secure password is generated automatically.</p>}
        {advanced && (<>
          <Field id="db-user" label="User name" before={prefix}>
            <input id="db-user" className={input} value={user} onChange={(e) => setUser(e.target.value.toLowerCase())} pattern={namePattern} title={nameHint} placeholder={name || "same as the database name"} autoComplete="off" />
          </Field>
          <Field id="db-pass" label="Password"
            before={<button type="button" onClick={() => { setPassword(generatePassword()); setShow(true); }} aria-label="Generate a random password" title="Generate a random password">
              <svg viewBox="0 0 24 24" className="h-5 w-5 text-sky-700 dark:text-sky-300" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true"><path d="M4 4h12v12H4zM8 8h.01M12 12h.01M19 9l2 2v9a1 1 0 01-1 1H11l-2-2" /></svg></button>}
            after={<button type="button" onClick={() => setShow((s) => !s)} aria-label={show ? "Hide password" : "Show password"} aria-pressed={show}>
              <svg viewBox="0 0 24 24" className="h-5 w-5 text-sky-700 dark:text-sky-300" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true"><path d="M2 12s3.5-6.500 10-6.500S22 12 22 12s-3.500 6.500-10 6.500S2 12 2 12zM12 9.500a2.500 2.500 0 100 5 2.500 2.500 0 000-5z" />{show && <path d="M4 20L20 4" />}</svg></button>}>
            <input id="db-pass" className={input} type={show ? "text" : "password"} value={password} onChange={(e) => setPassword(e.target.value)} minLength={12} autoComplete="new-password" required />
          </Field>
        </>)}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <button type="button" className="flex items-center gap-2 text-sm" onClick={() => setAdvanced((a) => !a)} aria-expanded={advanced}>
            <span aria-hidden="true">{advanced ? "˄" : "˅"}</span> Advanced mode
          </button>
          <button className="inline-flex items-center gap-2 rounded bg-sky-700 px-6 py-2.5 text-sm font-semibold uppercase text-white hover:bg-sky-600 disabled:opacity-50" disabled={busy}>
            <span aria-hidden="true">⊕</span> {busy ? "Creating…" : "Create"}
          </button>
        </div>
      </form>
    </section>
  );
}
