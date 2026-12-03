import { api4 } from "./api4";

// Opens one mailbox in webmail, in a new tab. The tab is opened immediately (while the click still
// counts, so pop-up blockers allow it) and the one-time token is POSTed into it from a form, so it
// never appears in a URL, history or logs.
export async function openWebmail(mailboxId: number): Promise<void> {
  const name = `hostrix_webmail_${mailboxId}`;
  const tab = window.open("about:blank", name);
  try {
    const r = await api4.mailboxWebmail(mailboxId);
    const form = document.createElement("form");
    form.method = "POST"; form.action = r.url; form.target = name;
    const input = document.createElement("input");
    input.type = "hidden"; input.name = "_hostrix_token"; input.value = r.token;
    form.appendChild(input); document.body.appendChild(form); form.submit(); form.remove();
  } catch (e) {
    tab?.close();
    throw e;
  }
}
