import { useEffect, useState } from "react";

// clipboard access can be refused (plain http, browser settings): fall back to a selected textarea
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const t = document.createElement("textarea");
    t.value = text; t.style.position = "fixed"; t.style.opacity = "0";
    document.body.appendChild(t); t.select();
    const ok = document.execCommand("copy");
    t.remove();
    return ok;
  }
}

// value may be fetched on demand. When copying fails, onFail gets the text so it can be shown.
export default function CopyButton({ value, label = "Copy", className = "btn-ghost", onFail, onError }: {
  value: string | (() => Promise<string>); label?: string; className?: string; onFail?: (text: string) => void; onError?: (e: unknown) => void;
}) {
  const [done, setDone] = useState(false);
  useEffect(() => { if (!done) return; const t = setTimeout(() => setDone(false), 2000); return () => clearTimeout(t); }, [done]);
  const copy = async () => {
    try {
      const text = typeof value === "string" ? value : await value();
      if (await copyText(text)) setDone(true);
      else onFail?.(text);
    } catch (e) { onError?.(e); }
  };
  return <button type="button" className={`${className} whitespace-nowrap`} onClick={copy} aria-live="polite">{done ? "Copied ✓" : label}</button>;
}
