import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { api, fmtBytes, FSEntry, TrashItem, User } from "../api";
import { AccountSelect, useAccountPicker } from "../components/AccountPicker";
import { languageFor } from "../components/Editor";

const Editor = lazy(() => import("../components/Editor"));
const errMsg = (e: unknown) => (e instanceof Error ? e.message : "failed");
const join = (dir: string, name: string) => (dir === "." || dir === "" ? name : `${dir}/${name}`);
const parentOf = (p: string) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : ".");
const CHUNK = 400 * 1024;

interface Upload { id: string; name: string; sent: number; size: number; error?: string }

export default function Files({ me, dark }: { me: User; dark: boolean }) {
  const { manager, customers, accountId, setAccountId } = useAccountPicker(me);
  const ready = !manager || accountId !== undefined;
  const [path, setPath] = useState(".");
  const [entries, setEntries] = useState<FSEntry[]>([]);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [view, setView] = useState<"files" | "trash" | "search" | "usage">("files");
  const [trash, setTrash] = useState<TrashItem[]>([]);
  const [found, setFound] = useState<string[]>([]);
  const [usage, setUsage] = useState<{ bytes: number; files: number; top: FSEntry[] } | null>(null);
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [uploads, setUploads] = useState<Upload[]>([]);
  const [drag, setDrag] = useState(false);
  const [editor, setEditor] = useState<{ path: string; content: string; saved: string } | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const load = useCallback(() => {
    if (!ready) return;
    setError("");
    api.list(path, accountId).then((r) => { setEntries(r.entries); setSel(new Set()); }).catch((e) => setError(errMsg(e)));
  }, [path, accountId, ready]);
  useEffect(load, [load]);

  const act = async (fn: () => Promise<unknown>, ok?: string) => {
    setError(""); setNote("");
    try { await fn(); if (ok) setNote(ok); load(); } catch (e) { setError(errMsg(e)); }
  };
  const selected = [...sel];
  const one = selected.length === 1 ? selected[0] : null;
  const toggle = (n: string) => setSel((s) => { const x = new Set(s); x.has(n) ? x.delete(n) : x.add(n); return x; });

  // ---- operations ----
  const mkdir = () => { const n = window.prompt("New folder name"); if (n) act(() => api.fsOp("mkdir", { path: join(path, n) }, accountId)); };
  const touch = () => { const n = window.prompt("New file name"); if (n) act(() => api.fsOp("touch", { path: join(path, n) }, accountId)); };
  const rename = () => { if (!one) return; const n = window.prompt("New name", one); if (n && n !== one) act(() => api.fsOp("move", { from: join(path, one), to: join(path, n) }, accountId)); };
  const moveCopy = (op: "move" | "copy") => {
    if (!one) return;
    const to = window.prompt(`${op === "move" ? "Move" : "Copy"} "${one}" to (full path from your home, e.g. domains/example.com/public_html/${one})`, join(path, one));
    if (to) act(() => api.fsOp(op, { from: join(path, one), to }, accountId), op === "move" ? "Moved." : "Copied.");
  };
  const del = (permanent: boolean) => {
    if (selected.length === 0) return;
    const msg = permanent ? `Permanently delete ${selected.length} item(s)? This cannot be undone.` : `Move ${selected.length} item(s) to the trash?`;
    if (window.confirm(msg)) act(() => api.fsOp("delete", { paths: selected.map((n) => join(path, n)), permanent }, accountId), permanent ? "Deleted." : "Moved to trash.");
  };
  const chmod = () => { if (!one) return; const m = window.prompt("Permissions (octal, e.g. 0644 for files, 0755 for folders)", "0644"); if (m) act(() => api.fsOp("chmod", { path: join(path, one), mode: m }, accountId), "Permissions changed."); };
  const archive = (format: "zip" | "tar.gz") => {
    if (selected.length === 0) return;
    const dest = window.prompt("Archive name", join(path, `archive-${Date.now() % 100000}.${format}`));
    if (dest) act(() => api.fsOp("archive", { paths: selected.map((n) => join(path, n)), dest, format }, accountId), "Archive created.");
  };
  const extract = () => {
    if (!one) return;
    const dest = window.prompt(`Extract "${one}" into folder`, path);
    if (dest) act(() => api.fsOp("extract", { path: join(path, one), dest }, accountId).then((r) => setNote(`Extracted ${r.count} entries${r.skipped ? `, skipped ${r.skipped} unsafe (links/special)` : ""}.`)));
  };
  const open = async (e: FSEntry) => {
    if (e.type === "dir") { setPath(join(path, e.name)); setView("files"); return; }
    if (e.type !== "file") return;
    try {
      const r = await api.readText(join(path, e.name), accountId);
      if (r.binary) { setError(`${e.name} is a binary file: download it instead.`); return; }
      setEditor({ path: join(path, e.name), content: r.content ?? "", saved: r.content ?? "" });
    } catch (err) { setError(errMsg(err)); }
  };
  const save = async () => {
    if (!editor) return;
    try { await api.saveText(editor.path, editor.content, accountId); setEditor({ ...editor, saved: editor.content }); setNote(`Saved ${editor.path}`); }
    catch (err) { setError(errMsg(err)); }
  };
  const closeEditor = () => { if (editor && editor.content !== editor.saved && !window.confirm("Discard unsaved changes?")) return; setEditor(null); load(); };

  // ---- uploads (chunked, resumable per chunk, drag and drop) ----
  const uploadFiles = async (files: FileList | File[]) => {
    for (const f of Array.from(files)) {
      const id = crypto.randomUUID().replace(/-/g, "").slice(0, 24);
      const dest = join(path, f.name);
      setUploads((u) => [...u, { id, name: f.name, sent: 0, size: f.size }]);
      try {
        let off = 0;
        do {
          const end = Math.min(off + CHUNK, f.size);
          await api.uploadChunk(dest, id, off, end >= f.size, f.slice(off, end), accountId);
          off = end;
          setUploads((u) => u.map((x) => (x.id === id ? { ...x, sent: off } : x)));
        } while (off < f.size);
        setUploads((u) => u.filter((x) => x.id !== id));
      } catch (e) {
        setUploads((u) => u.map((x) => (x.id === id ? { ...x, error: errMsg(e) } : x)));
      }
    }
    load();
  };
  const onDrop = (e: React.DragEvent) => { e.preventDefault(); setDrag(false); if (e.dataTransfer.files.length) uploadFiles(e.dataTransfer.files); };

  const doSearch = async () => { if (!query.trim()) return; try { setFound((await api.search(path, query, accountId)).paths); setView("search"); } catch (e) { setError(errMsg(e)); } };
  const showTrash = async () => { try { setTrash((await api.trash(accountId)).items); setView("trash"); } catch (e) { setError(errMsg(e)); } };
  const showUsage = async () => { try { setUsage(await api.usage(path, accountId)); setView("usage"); } catch (e) { setError(errMsg(e)); } };
  const crumbs = path === "." ? [] : path.split("/");

  return (
    <div className="space-y-4" onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={onDrop}>
      {manager && <AccountSelect customers={customers} accountId={accountId} setAccountId={setAccountId} />}
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {note && <p role="status" className="text-sm text-green-700 dark:text-green-400">{note}</p>}

      {editor ? (
        <section className="card space-y-3" aria-label="Editor">
          <div className="flex flex-wrap items-center gap-2">
            <b className="break-all">{editor.path}</b>{editor.content !== editor.saved && <span className="text-amber-600">● unsaved</span>}
            <div className="ml-auto flex gap-2"><button className="btn" onClick={save}>Save (Ctrl+S)</button><button className="btn-ghost" onClick={closeEditor}>Close</button></div>
          </div>
          <Suspense fallback={<p className="text-sm text-slate-500">Loading editor…</p>}>
            <Editor key={editor.path} value={editor.content} language={languageFor(editor.path)} dark={dark} onChange={(v) => setEditor((x) => (x ? { ...x, content: v } : x))} onSave={save} />
          </Suspense>
        </section>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-1 text-sm" aria-label="Location">
            <button className="btn-ghost" onClick={() => { setPath("."); setView("files"); }}>Home folder</button>
            {crumbs.map((c, i) => <span key={i} className="flex items-center gap-1">/<button className="btn-ghost" onClick={() => { setPath(crumbs.slice(0, i + 1).join("/")); setView("files"); }}>{c}</button></span>)}
          </div>
          <div className="card flex flex-wrap items-center gap-2" role="toolbar" aria-label="File actions">
            <button className="btn" onClick={() => fileInput.current?.click()}>Upload</button>
            <input ref={fileInput} type="file" multiple hidden onChange={(e) => { if (e.target.files) uploadFiles(e.target.files); e.target.value = ""; }} />
            <button className="btn-ghost" onClick={mkdir}>New folder</button><button className="btn-ghost" onClick={touch}>New file</button>
            <span className="mx-1 h-5 w-px bg-slate-300 dark:bg-slate-600" />
            <button className="btn-ghost" disabled={!one} onClick={rename}>Rename</button>
            <button className="btn-ghost" disabled={!one} onClick={() => moveCopy("move")}>Move</button>
            <button className="btn-ghost" disabled={!one} onClick={() => moveCopy("copy")}>Copy</button>
            <button className="btn-ghost" disabled={!one} onClick={chmod}>Permissions</button>
            <button className="btn-ghost" disabled={!one || entries.find((e) => e.name === one)?.type !== "file"} onClick={() => { window.location.href = api.downloadUrl(join(path, one!), accountId); }}>Download</button>
            <button className="btn-ghost" disabled={selected.length === 0} onClick={() => archive("zip")}>Zip</button>
            <button className="btn-ghost" disabled={selected.length === 0} onClick={() => archive("tar.gz")}>tar.gz</button>
            <button className="btn-ghost" disabled={!one} onClick={extract}>Extract</button>
            <button className="btn-danger" disabled={selected.length === 0} onClick={() => del(false)}>Delete</button>
            <button className="btn-danger" disabled={selected.length === 0} onClick={() => del(true)} title="Skip the trash">Delete forever</button>
            <form className="ml-auto flex gap-1" onSubmit={(e) => { e.preventDefault(); doSearch(); }} role="search">
              <input className="input w-40" placeholder="Search names…" aria-label="Search names" value={query} onChange={(e) => setQuery(e.target.value)} /><button className="btn-ghost">Search</button>
            </form>
            <button className="btn-ghost" onClick={showUsage}>Disk usage</button><button className="btn-ghost" onClick={showTrash}>Trash</button>
          </div>

          {uploads.length > 0 && (
            <ul className="card space-y-2 text-sm" aria-label="Uploads">
              {uploads.map((u) => (
                <li key={u.id}><div className="flex justify-between"><span>{u.name}</span><span>{u.error ? <span className="text-red-600">{u.error}</span> : `${Math.round((u.sent / Math.max(u.size, 1)) * 100)}%`}</span></div>
                  <progress value={u.sent} max={Math.max(u.size, 1)} aria-label={`Upload ${u.name}`} /></li>
              ))}
            </ul>
          )}

          {view === "files" && (
            <div className={`card overflow-x-auto p-0 ${drag ? "ring-2 ring-sky-500" : ""}`}>
              <table className="w-full text-sm">
                <thead className="text-left text-xs uppercase text-slate-500"><tr><th className="w-8 p-3"><input type="checkbox" aria-label="Select all" checked={entries.length > 0 && sel.size === entries.length} onChange={(e) => setSel(e.target.checked ? new Set(entries.map((x) => x.name)) : new Set())} /></th><th className="p-3">Name</th><th className="p-3">Size</th><th className="p-3">Perms</th><th className="p-3">Modified</th></tr></thead>
                <tbody>
                  {path !== "." && <tr className="border-t border-slate-200 dark:border-slate-700"><td /><td className="p-3" colSpan={4}><button className="text-sky-600 hover:underline dark:text-sky-400" onClick={() => setPath(parentOf(path))}>⬑ ..</button></td></tr>}
                  {entries.map((e) => (
                    <tr key={e.name} className="border-t border-slate-200 dark:border-slate-700">
                      <td className="p-3"><input type="checkbox" aria-label={`Select ${e.name}`} checked={sel.has(e.name)} onChange={() => toggle(e.name)} /></td>
                      <td className="p-3"><button className="text-left hover:underline" onClick={() => open(e)}>{e.type === "dir" ? "📁 " : e.type === "link" ? "🔗 " : "📄 "}{e.name}{e.type === "link" && e.target ? ` → ${e.target}` : ""}</button></td>
                      <td className="p-3">{e.type === "dir" ? "—" : fmtBytes(e.size)}</td>
                      <td className="p-3 font-mono">{e.mode.toString(8).padStart(4, "0")}</td>
                      <td className="p-3">{new Date(e.mtime * 1000).toLocaleString()}</td>
                    </tr>
                  ))}
                  {entries.length === 0 && <tr><td className="p-3 text-slate-500" colSpan={5}>Empty folder. Drop files here to upload.</td></tr>}
                </tbody>
              </table>
            </div>
          )}
          {view === "search" && (
            <div className="card"><div className="mb-2 flex items-center"><b>{found.length} result(s) for “{query}”</b><button className="btn-ghost ml-auto" onClick={() => setView("files")}>Back</button></div>
              <ul className="text-sm">{found.map((p) => <li key={p}><button className="hover:underline" onClick={() => { setPath(parentOf(p)); setView("files"); }}>{p}</button></li>)}</ul></div>
          )}
          {view === "usage" && usage && (
            <div className="card"><div className="mb-2 flex items-center"><b>{fmtBytes(usage.bytes)} in {usage.files} files under {path === "." ? "~" : path}</b><button className="btn-ghost ml-auto" onClick={() => setView("files")}>Back</button></div>
              <ul className="space-y-2 text-sm">{usage.top.slice(0, 15).map((t) => <li key={t.name}><div className="flex justify-between"><span>{t.type === "dir" ? "📁" : "📄"} {t.name}</span><span>{fmtBytes(t.size)}</span></div><progress value={t.size} max={Math.max(usage.bytes, 1)} aria-label={`${t.name} share`} /></li>)}</ul></div>
          )}
          {view === "trash" && (
            <div className="card"><div className="mb-2 flex items-center gap-2"><b>Trash</b>
              <button className="btn-danger ml-auto" disabled={trash.length === 0} onClick={() => window.confirm("Permanently empty the trash?") && act(() => api.fsOp("trash/empty", {}, accountId).then(showTrash))}>Empty trash</button>
              <button className="btn-ghost" onClick={() => setView("files")}>Back</button></div>
              <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-700">{trash.map((t) => (
                <li key={t.id} className="flex items-center gap-2 py-2"><span className="break-all">{t.original}</span><span className="text-slate-400">{new Date(t.deleted * 1000).toLocaleString()}</span>
                  <button className="btn-ghost ml-auto" onClick={() => act(() => api.fsOp("trash/restore", { id: t.id }, accountId).then(showTrash), "Restored.")}>Restore</button></li>))}
                {trash.length === 0 && <li className="py-2 text-slate-500">The trash is empty.</li>}</ul></div>
          )}
        </>
      )}
    </div>
  );
}
