import { useEffect, useRef } from "react";

// Monaco is bundled locally (no CDN) and loaded lazily: only when a file is opened in the editor.
// Workers are emitted by Vite as same-origin files so the strict CSP (script/worker 'self') holds.
const langByExt: Record<string, string> = {
  php: "php", js: "javascript", mjs: "javascript", cjs: "javascript", jsx: "javascript", ts: "typescript", tsx: "typescript",
  json: "json", css: "css", scss: "scss", less: "less", html: "html", htm: "html", xml: "xml", svg: "xml", md: "markdown",
  sh: "shell", bash: "shell", py: "python", sql: "sql", yml: "yaml", yaml: "yaml", ini: "ini", conf: "ini", htaccess: "ini",
  txt: "plaintext", env: "ini", twig: "html", vue: "html", rb: "ruby", go: "go", java: "java", c: "c", cpp: "cpp",
};

export function languageFor(name: string): string {
  const ext = name.includes(".") ? name.split(".").pop()!.toLowerCase() : "";
  return langByExt[ext] ?? "plaintext";
}

interface Props {
  value: string;
  language: string;
  dark: boolean;
  onChange: (v: string) => void;
  onSave: () => void;
}

export default function Editor({ value, language, dark, onChange, onSave }: Props) {
  const host = useRef<HTMLDivElement>(null);
  const editorRef = useRef<{ dispose(): void } | null>(null);
  const saveRef = useRef(onSave);
  saveRef.current = onSave;
  const changeRef = useRef(onChange);
  changeRef.current = onChange;

  useEffect(() => {
    let disposed = false;
    (async () => {
      const [monaco, workerMod] = await Promise.all([
        import("monaco-editor/esm/vs/editor/edcore.main"),
        import("monaco-editor/esm/vs/editor/editor.worker?worker"),
        import("monaco-editor/esm/vs/basic-languages/monaco.contribution"),
      ]);
      (self as unknown as { MonacoEnvironment: unknown }).MonacoEnvironment = { getWorker: () => new workerMod.default() };
      if (disposed || !host.current) return;
      const ed = monaco.editor.create(host.current, {
        value, language, theme: dark ? "vs-dark" : "vs", automaticLayout: true, minimap: { enabled: false }, fontSize: 13,
        scrollBeyondLastLine: false, tabSize: 2,
      });
      ed.onDidChangeModelContent(() => changeRef.current(ed.getValue()));
      ed.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS, () => saveRef.current());
      editorRef.current = ed;
    })();
    return () => { disposed = true; editorRef.current?.dispose(); editorRef.current = null; };
    // the editor instance is created once per mounted file; value/language changes remount via key
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return <div ref={host} className="h-[60vh] w-full rounded border border-slate-300 dark:border-slate-600" aria-label="Code editor" />;
}
