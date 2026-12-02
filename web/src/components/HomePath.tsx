// Folder fields are relative to the account's home. People often type the home prefix as well
// ("home/domains/…", "/home/name/…"), which would silently create a second tree inside the home.
export const homePath = (s: string) => s.trim().replace(/^(~\/|\/?home\/(?=(domains|apps)\/)|\/home\/[^/]+\/)/, "");

export function FullPath({ user, path }: { user?: string | null; path: string }) {
  const rel = homePath(path);
  if (!rel) return null;
  return <p className="mt-1 break-all text-xs text-slate-500 dark:text-slate-400">Full path: <code>/home/{user ?? "…"}/{rel}</code></p>;
}
