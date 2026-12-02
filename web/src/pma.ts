import { api4 } from "./api4";

// Signs in to phpMyAdmin in a new tab. The tab is opened immediately (while the click still
// counts, so pop-up blockers allow it) and the one-time token is POSTed into it from a form,
// so it never appears in a URL, history or logs.
export async function openPhpMyAdmin(accountId?: number): Promise<void> {
  const tab = window.open("about:blank", "hostrix_pma");
  try {
    const r = await api4.sso(accountId);
    const form = document.createElement("form");
    form.method = "POST"; form.action = r.url; form.target = "hostrix_pma";
    const input = document.createElement("input");
    input.type = "hidden"; input.name = "token"; input.value = r.token;
    form.appendChild(input); document.body.appendChild(form); form.submit(); form.remove();
  } catch (e) {
    tab?.close();
    throw e;
  }
}
