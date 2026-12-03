// The API documentation inside the panel. It is docs/api.md itself, so the two cannot drift apart.
import { ReactNode } from "react";
import source from "../../../docs/api.md?raw";

type Block =
  | { kind: "heading"; level: number; text: string }
  | { kind: "code"; text: string }
  | { kind: "table"; rows: string[][] }
  | { kind: "list"; ordered: boolean; start: number; items: string[] }
  | { kind: "text"; text: string };

const item = /^(?:-|(\d+)\.) +(.*)$/;
const cells = (line: string) => line.slice(1, -1).split("|").map((c) => c.trim());

// Only the Markdown that docs/api.md uses: headings, code fences, tables, flat lists, paragraphs.
function parse(md: string): Block[] {
  const lines = md.split(/\r?\n/);
  const out: Block[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const heading = /^(#{1,3}) +(.*)$/.exec(line);
    const first = item.exec(line);
    if (line.startsWith("```")) {
      const code: string[] = [];
      while (++i < lines.length && !lines[i].startsWith("```")) code.push(lines[i]);
      out.push({ kind: "code", text: code.join("\n") });
    } else if (heading) {
      out.push({ kind: "heading", level: heading[1].length, text: heading[2] });
    } else if (line.startsWith("|")) {
      const rows = [cells(line)];
      i++; // the |---| line
      while (lines[i + 1]?.startsWith("|")) rows.push(cells(lines[++i]));
      out.push({ kind: "table", rows });
    } else if (first) {
      const items = [first[2]];
      for (let next; (next = item.exec(lines[i + 1] ?? "")); i++) items.push(next[2]);
      out.push({ kind: "list", ordered: !!first[1], start: Number(first[1] ?? 1), items });
    } else if (line.trim()) {
      const text = [line];
      while (lines[i + 1]?.trim() && !/^(#|\||```|- |\d+\. )/.test(lines[i + 1])) text.push(lines[++i]);
      out.push({ kind: "text", text: text.join(" ") });
    }
  }
  return out;
}

// `code`, **bold** and [links](url). Links to files of the repository are shown as plain words.
function inline(text: string): ReactNode[] {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\([^)]+\))/).map((part, i) => {
    if (part.startsWith("`")) return <code key={i} className="break-words rounded bg-slate-100 px-1 text-[0.9em] dark:bg-slate-900">{part.slice(1, -1)}</code>;
    if (part.startsWith("**")) return <strong key={i}>{part.slice(2, -2)}</strong>;
    const link = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(part);
    if (!link) return part;
    return link[2].startsWith("https://") ? <a key={i} className="text-sky-700 underline dark:text-sky-300" href={link[2]} target="_blank" rel="noreferrer">{link[1]}</a> : link[1];
  });
}

// The examples use the name this panel was opened with.
const blocks = parse(source.split("server.example.com").join(window.location.hostname));
const anchor = (i: number) => `doc-${i}`;

function render(b: Block, i: number) {
  switch (b.kind) {
    case "heading":
      if (b.level === 1) return <h1 key={i} className="text-xl font-bold">{inline(b.text)}</h1>;
      if (b.level === 2) return <h2 key={i} id={anchor(i)} className="scroll-mt-4 border-t border-slate-200 pt-4 text-lg font-semibold dark:border-slate-700">{inline(b.text)}</h2>;
      return <h3 key={i} id={anchor(i)} className="scroll-mt-4 font-semibold">{inline(b.text)}</h3>;
    case "code":
      return <pre key={i} className="overflow-x-auto rounded bg-slate-100 p-3 text-xs dark:bg-slate-900"><code>{b.text}</code></pre>;
    case "table":
      return (
        <div key={i} className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500"><tr>{b.rows[0].map((c, n) => <th key={n} className="py-1 pr-4">{inline(c)}</th>)}</tr></thead>
            <tbody>{b.rows.slice(1).map((r, n) => <tr key={n} className="border-t border-slate-200 align-top dark:border-slate-700">{r.map((c, m) => <td key={m} className="py-1.5 pr-4">{inline(c)}</td>)}</tr>)}</tbody>
          </table>
        </div>
      );
    case "list": {
      const items = b.items.map((t, n) => <li key={n}>{inline(t)}</li>);
      return b.ordered
        ? <ol key={i} start={b.start} className="list-decimal space-y-1 pl-6 text-sm">{items}</ol>
        : <ul key={i} className="list-disc space-y-1 pl-6 text-sm">{items}</ul>;
    }
    case "text":
      return <p key={i} className="text-sm">{inline(b.text)}</p>;
  }
}

export default function ApiDocs({ onTokens }: { onTokens: () => void }) {
  const contents = blocks.flatMap((b, i) => (b.kind === "heading" && b.level > 1 ? [{ ...b, i }] : []));
  return (
    <div className="grid gap-4 lg:grid-cols-[16rem_minmax(0,1fr)]">
      <nav aria-label="Documentation contents" className="card h-fit space-y-1 lg:sticky lg:top-4">
        <button className="btn mb-2 w-full" onClick={onTokens}>Create an API token</button>
        {contents.map((h) => (
          <button key={h.i} className={`block w-full text-left text-sm hover:underline ${h.level === 3 ? "pl-3 text-slate-500 dark:text-slate-400" : "font-medium"}`}
            onClick={() => document.getElementById(anchor(h.i))?.scrollIntoView({ behavior: "smooth" })}>{h.text}</button>
        ))}
      </nav>
      <article className="card min-w-0 space-y-3">{blocks.map(render)}</article>
    </div>
  );
}
