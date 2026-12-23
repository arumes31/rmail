// Rmail web client: reader. An ES module; web.js loads every module, then starts them.
import { LOCALE, api, el, fold, icon, node, shared, state, t, toast } from "/assets/web-core.js";
import { findFolder, loadFolders } from "/assets/web-folders.js";
import { initials, isListed, labelChips, openFolder, renderList } from "/assets/web-list.js";
import { act, moveTo, setCommandsEnabled } from "/assets/web-commands.js";
import { addressesOf, knownSender, openCompose } from "/assets/web-compose.js";
import { dialog } from "/assets/web-folderadmin.js";
import { calAddDays, labelled, showView, when } from "/assets/web-calendar.js";
// ---- reading pane --------------------------------------------------------

export function clearReading() {
  shared.current = null;
  const pane = el("web-reading");
  for (const child of Array.from(pane.children)) {
    if (child.id !== "web-reading-empty") child.remove();
  }
  const empty = el("web-reading-empty");
  empty.hidden = false;
  empty.textContent = "";
  empty.appendChild(icon("Mail"));
  empty.appendChild(node("div", "mt-empty__title", t("Select an item to read")));
  pane.classList.remove("is-open");
  setCommandsEnabled(false);
}

// Open one message, or with `threadUids` (newest first) a whole conversation.
export async function openMessage(uid, threadUids, focusPane = false) {
  const uids = threadUids && threadUids.length > 1 ? threadUids : [uid];
  const folder = state.folder;
  const prevSelected = state.selected;
  const prevSelectedUids = state.selectedUids;
  state.selected = uid;
  state.selectedUids = uids;
  let all;
  try {
    // At most five requests in flight; results keep the uid order.
    all = new Array(uids.length);
    let next = 0;
    const worker = async () => {
      while (next < uids.length) {
        const at = next++;
        all[at] = await api(`/mail/message?folder=${encodeURIComponent(folder)}&uid=${uids[at]}`);
      }
    };
    await Promise.all(Array.from({ length: Math.min(5, uids.length) }, worker));
  } catch (error) {
    if (state.selected === uid && state.folder === folder) {
      state.selected = prevSelected;
      state.selectedUids = prevSelectedUids;
    }
    toast(error.message, "error");
    return;
  }
  // Superseded while loading: another row was opened, folder changed, or rows were ticked.
  if (state.selected !== uid || state.folder !== folder || state.checked.size) return;
  let changed = false;
  for (const one of uids) {
    const listed = state.messages.find((m) => isListed(m, one));
    if (listed && !listed.seen) {
      listed.seen = true;
      changed = true;
    }
  }
  if (changed) loadFolders().catch(() => {});
  renderList();
  const pane = el("web-reading");
  clearReading();
  shared.current = all[0];
  el("web-reading-empty").hidden = true;
  pane.classList.add("is-open");
  pane.scrollTop = 0;
  pane.tabIndex = -1;
  setCommandsEnabled(true);
  // On narrow screens the pane covers the list; CSS shows this button there.
  const close = node("button", "mt-icon-btn web-reading__close");
  close.type = "button";
  close.title = t("Back to the list");
  close.setAttribute("aria-label", t("Back to the list"));
  close.appendChild(icon("Close"));
  close.addEventListener("click", () => {
    clearReading();
    el("web-messages").querySelector(".web-row.is-selected, .web-row")?.focus();
  });
  pane.appendChild(close);
  // Oldest first, like reading a conversation.
  for (const data of all.slice().reverse()) pane.appendChild(renderMessage(data));
  if (!pane.dataset.escBound) {
    pane.dataset.escBound = "1";
    pane.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      if (document.querySelector(".mt-dialog-backdrop, #web-more-menu")) return;
      if (pane.querySelector(".web-reading__close")?.getClientRects().length) clearReading();
      el("web-messages").querySelector(".web-row.is-selected, .web-row")?.focus();
    });
  }
  if (focusPane) pane.focus();
}

// iCalendar DATE / DATE-TIME (20261119T100000Z) in the reader's locale;
// anything else is shown as sent. Times without Z are floating or TZID-bound.
function icalTime(value) {
  const date = icalDate(value);
  if (!date) return value;
  if (!/T/.test(value)) return date.toLocaleDateString(LOCALE);
  return date.toLocaleString(LOCALE, { dateStyle: "medium", timeStyle: "short" });
}

// The same values as a Date (null when not one); like the calendar view, a
// TZID-bound time is read as local time.
function icalDate(value) {
  const m = /^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})(Z?))?$/.exec(value || "");
  if (!m) return null;
  const [, y, mo, d, h, mi, s, utc] = m;
  if (h === undefined) return new Date(+y, mo - 1, +d);
  return utc ? new Date(Date.UTC(+y, mo - 1, +d, +h, +mi, +s)) : new Date(+y, mo - 1, +d, +h, +mi, +s);
}

// The user's own events overlapping the invitation's time.
// shortcut: only the invitation's first occurrence is checked, not its repeats.
async function inviteConflicts(invite) {
  const start = icalDate(invite.start);
  if (!start) return [];
  const allDay = !/T/.test(invite.start);
  const end = icalDate(invite.end) || (allDay ? calAddDays(start, 1) : new Date(start.getTime() + 3600000));
  const day = (date, offset) => {
    const d = new Date(date.getTime() + offset * 86400000);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  };
  const data = await api(`/calendar/events?from=${day(start, -1)}&to=${day(end, 1)}`);
  return (data.events || []).filter((event) => {
    if (event.owner && state.address && event.owner.toLowerCase() !== state.address.toLowerCase()) return false; // shared with me
    const from = new Date(event.all_day ? `${event.start}T00:00:00` : event.start);
    const until = event.end ? new Date(event.all_day ? `${event.end}T00:00:00` : event.end) : event.all_day ? calAddDays(from, 1) : from;
    // The invitation itself, once accepted.
    if (invite.uid && event.ical_uid === invite.uid) return false;
    return from < end && until > start;
  });
}

// A calendar invitation: what, when, and Accept / Tentative / Decline.
function renderInvite(data) {
  const box = node("div", "web-security web-invite");
  const query = `folder=${encodeURIComponent(data.folder)}&uid=${data.uid}`;
  const info = node("div", "web-invite__info", t("Calendar invitation"));
  box.appendChild(info);
  api(`/mail/invite?${query}`).then((invite) => {
    const at = invite.start ? ` · ${icalTime(invite.start)}` : "";
    const where = invite.location ? ` · ${invite.location}` : "";
    info.textContent = `${t("Invitation: {title}", { title: invite.summary || t("(no title)") })}${at}${where}`;
    inviteConflicts(invite).then((events) => {
      if (!events.length) return;
      const names = events.slice(0, 3).map((event) => `${event.summary || t("(no title)")} (${when(event)})`).join("; ");
      const more = events.length > 3 ? ` ${t("and {count} more", { count: events.length - 3 })}` : "";
      const notice = node("div", "web-invite__conflicts");
      notice.append(icon("Warning"), document.createTextNode(` ${t("Conflicts with: {events}", { events: names })}${more}`));
      info.after(notice);
    }).catch(() => {});
  }).catch(() => box.remove());
  for (const [partstat, label] of [["ACCEPTED", "Accept"], ["TENTATIVE", "Tentative"], ["DECLINED", "Decline"]]) {
    const button = node("button", "mt-btn", t(label));
    button.type = "button";
    button.addEventListener("click", async () => {
      try {
        await api("/mail/invite", { method: "POST", body: { folder: data.folder, uid: data.uid, partstat } });
        toast(t("Answer sent: {answer}", { answer: t(label) }));
        for (const b of box.querySelectorAll("button")) b.disabled = true;
      } catch (error) {
        toast(error.message, "error");
      }
    });
    box.appendChild(button);
  }
  return box;
}

function renderMessage(data) {
  const uid = data.uid;
  const reading = node("article", "web-reading");
  const header = node("header", "web-reading__header");
  const subjectRow = node("div", "web-reading__subjectrow");
  const title = node("h2", "web-reading__subject", data.subject || t("(no subject)"));
  const labels = node("span", "web-reading__labels");
  labels.dataset.uid = String(uid);
  labels.dataset.folder = data.folder || state.folder;
  labels.keywords = data.keywords || [];
  labels.append(...labelChips(labels.keywords));
  title.appendChild(labels);
  subjectRow.appendChild(title);
  const actions = node("div", "web-reading__subjectactions");
  if (/^drafts$/i.test(data.folder || "")) {
    const edit = node("button", "mt-btn", t("Edit draft"));
    edit.type = "button";
    edit.addEventListener("click", () => {
      shared.current = data;
      openCompose("draft");
    });
    actions.appendChild(edit);
  }
  if (data.unsubscribe) {
    const unsubscribe = node("button", "mt-btn mt-btn--link", t("Unsubscribe"));
    unsubscribe.type = "button";
    unsubscribe.addEventListener("click", () => (data.one_click ? oneClickUnsubscribe(data) : unsubscribeFrom(data.unsubscribe)));
    actions.appendChild(unsubscribe);
  }
  const print = node("button", "mt-icon-btn");
  print.type = "button";
  print.title = t("Print");
  print.setAttribute("aria-label", t("Print"));
  print.appendChild(icon("Print"));
  print.addEventListener("click", () => window.print());
  actions.appendChild(print);
  subjectRow.appendChild(actions);
  header.appendChild(subjectRow);
  const senderRow = node("div", "web-reading__senderrow");
  senderRow.appendChild(node("span", "mt-avatar mt-avatar--lg", initials(data.from)));
  const sender = node("div", "web-reading__sender");
  const from = node("div", "web-reading__from", data.from);
  // The MX's own sender check (Authentication-Results): verified means DMARC passed.
  const auth = data.auth || {};
  const [kind, label] = auth.dmarc === "pass" ? ["ok", t("Verified")] : auth.dmarc === "fail" ? ["bad", t("Not verified")] : ["unknown", t("Unchecked")];
  const badge = node("span", `web-auth web-auth--${kind}`, label);
  badge.title = data.auth
    ? `SPF: ${auth.spf || "-"} · DKIM: ${auth.dkim || "-"} · DMARC: ${auth.dmarc || "-"}`
    : t("No sender check from our mail server for this message.");
  from.appendChild(badge);
  sender.appendChild(from);
  sender.appendChild(node("div", "web-reading__to", data.cc ? t("To: {to}; Cc: {cc}", { to: data.to, cc: data.cc }) : t("To: {to}", { to: data.to })));
  // The Date header in the reader's locale; an unparsable one is shown as sent.
  const sent = new Date(data.date);
  const dateLine = node("div", "web-reading__date", Number.isNaN(sent.getTime()) ? data.date : sent.toLocaleString(LOCALE, { dateStyle: "medium", timeStyle: "short" }));
  dateLine.title = data.date || "";
  sender.appendChild(dateLine);
  senderRow.appendChild(sender);
  header.appendChild(senderRow);
  reading.appendChild(header);
  // Lookalike senders: an address in the name that is not the real one, or a punycode domain.
  const named = (/[^\s<>"'()]+@[^\s<>"'()]+/.exec((data.from || "").replace(/<[^<>]*>\s*$/, "")) || [])[0];
  const address = data.from_address || "";
  const lookalikes = [];
  if (named && address && named.toLowerCase().replace(/[.,;:]+$/, "") !== address) {
    lookalikes.push(t("The sender's name shows {named}, but the message comes from {address}.", { named, address }));
  }
  const domain = address.split("@")[1] || "";
  if (/(^|\.)xn--/.test(domain)) {
    lookalikes.push(t("The sender's domain {domain} uses international characters that can imitate another domain.", { domain }));
  }
  for (const text of lookalikes) {
    const notice = node("div", "web-security web-security--warning");
    notice.append(icon("Warning"), document.createTextNode(` ${text}`));
    reading.appendChild(notice);
  }
  // First mail from someone unknown: not a contact, not trusted, never written to.
  if (!state.shared && address && !data.trusted && address !== state.address.toLowerCase() && !/^(sent|drafts)$/i.test(data.folder || "")) {
    knownSender(address).then(async (known) => {
      if (known !== false) return;
      // Earlier mail from them anywhere also makes them known; a failed search shows nothing.
      const found = await api(`/mail/search?all=true&q=${encodeURIComponent(`from:${address}`)}`).catch(() => null);
      const at = Date.parse(data.date);
      const earlier = (found?.messages || []).some((m) => addressesOf(m.from).some((a) => a.toLowerCase() === address) && Date.parse(m.date) < at);
      if (!found || earlier || Number.isNaN(at)) return;
      const notice = node("div", "web-security");
      notice.append(icon("Info"), document.createTextNode(` ${t("First message from this sender.")}`));
      header.after(notice);
    });
  }
  const SECURITY = {
    "pgp-signed": ["Lock", "Signed with PGP. The signature is not checked here; open the message in a PGP-capable app to verify it."],
    "smime-signed": ["Certificate", "Signed with S/MIME. The signature is not checked here; your desktop mail app verifies it."],
    "pgp-encrypted": ["Lock", "Encrypted with PGP. Open it in a mail app that has your private key (for example Thunderbird)."],
    "smime-encrypted": ["Lock", "Encrypted with S/MIME. Open it in a mail app that has your certificate."],
  };
  if (SECURITY[data.security]) {
    const [iconName, text] = SECURITY[data.security];
    const notice = node("div", "web-security");
    notice.append(icon(iconName), document.createTextNode(` ${t(text)}`));
    reading.appendChild(notice);
  }

  if (data.invite) reading.appendChild(renderInvite(data));

  // Snoozed: when it comes back, and a way to bring it back now.
  if (!state.shared && (data.folder || state.folder) === "Snoozed") {
    api("/mail/snoozed").then((due) => {
      const until = due.snoozed && due.snoozed[String(uid)];
      if (!until) return;
      const notice = node("div", "web-security");
      const at = new Date(until * 1000).toLocaleString(LOCALE, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
      notice.append(icon("Clock"), document.createTextNode(` ${t("Snoozed until {time}.", { time: at })} `));
      const back = node("button", "mt-btn mt-btn--link", t("Unsnooze"));
      back.type = "button";
      back.addEventListener("click", () => act("/mail/unsnooze", { folder: "Snoozed", uids: [uid] }, t("Moved to Inbox."), false));
      notice.appendChild(back);
      header.after(notice);
    }).catch(() => {});
  }

  if (data.attachments.length) {
    const box = node("div", "web-attachments");
    for (const attachment of data.attachments) {
      const link = node("button", "web-attachment");
      link.type = "button";
      link.appendChild(icon("Attach"));
      link.appendChild(node("span", "web-attachment__name", attachment.name));
      link.appendChild(node("span", "web-attachment__size", formatSize(attachment.size)));
      link.addEventListener("click", () => download(uid, attachment, null, data.folder || state.folder));
      box.appendChild(link);
      if (previewKind(attachment)) {
        const show = node("button", "mt-btn mt-btn--link", t("Preview"));
        show.type = "button";
        show.addEventListener("click", () => preview(data.folder, uid, attachment));
        box.appendChild(show);
      }
    }
    if (data.attachments.length > 1) {
      const all = node("button", "mt-btn", t("Download all"));
      all.type = "button";
      all.addEventListener("click", () => {
        const folder = data.folder || state.folder;
        download(uid, { name: "attachments.zip" }, `/mail/attachments.zip?folder=${encodeURIComponent(folder)}&uid=${uid}`, folder);
      });
      box.appendChild(all);
    }
    reading.appendChild(box);
  }

  const content = node("div", "web-reading__content");
  // Formatted view by default, from its own URL (a sandboxed frame with an
  // email policy: inline styles and embedded images, never scripts).
  // Remote images and other external content load only for trusted
  // senders or when the reader asks, as in Outlook.
  // (`auto_images`: trusted, and the server authenticated the sender).
  let remote = Boolean(data.auto_images);
  const showBody = (html) => {
    content.textContent = "";
    if (html && data.html_view) {
      if (data.remote_images && !remote) {
        const bar = node("div", "web-reading__blocked");
        bar.appendChild(node("span", "", t("Images and external content in this message were blocked to protect your privacy.")));
        const load = node("button", "mt-btn mt-btn--link", t("Load images"));
        load.type = "button";
        load.addEventListener("click", () => {
          remote = true;
          showBody(true);
        });
        bar.appendChild(load);
        if (data.from_address) {
          const trust = node("button", "mt-btn mt-btn--link", t("Always trust {address}", { address: data.from_address }));
          trust.type = "button";
          trust.addEventListener("click", async () => {
            try {
              await api("/mail/trusted", { method: "POST", body: { sender: data.from_address, trusted: true } });
              data.trusted = true;
              remote = true;
              toast(t("Images from {address} will load.", { address: data.from_address }));
              showBody(true);
            } catch (error) {
              toast(error.message, "error");
            }
          });
          bar.appendChild(trust);
        }
        content.appendChild(bar);
      }
      const frame = document.createElement("iframe");
      frame.className = "web-reading__frame";
      frame.setAttribute("sandbox", "allow-popups allow-popups-to-escape-sandbox");
      frame.setAttribute("referrerpolicy", "no-referrer");
      frame.title = t("Message content");
      frame.src = data.html_view + (remote ? "&remote=1" : "");
      content.appendChild(frame);
      // A frame prints only its visible box: print the whole plain text in its place.
      if (data.text) {
        frame.classList.add("web-print-hide");
        content.appendChild(node("div", "web-reading__text web-print-only", data.text));
      }
      content.classList.add("has-frame");
    } else {
      content.classList.remove("has-frame");
      const text = node("div", "web-reading__text", data.text || t("(This message has no text.)"));
      // The formatted view is a sandboxed frame out of reach: only plain text is highlighted.
      if (state.search && data.text) highlight(text, state.search.terms);
      content.appendChild(text);
    }
    if (data.text && data.html_view) {
      const toggle = node("button", "mt-btn mt-btn--link", html ? t("Show plain text") : t("Show formatted"));
      toggle.type = "button";
      toggle.addEventListener("click", () => showBody(!html));
      content.prepend(toggle);
    }
  };
  showBody(Boolean(data.html_view));
  reading.appendChild(content);
  return reading;
}

export function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export async function download(uid, attachment, path, folder = state.folder) {
  try {
    const response = await api(
      path || `/mail/attachment?folder=${encodeURIComponent(folder)}&uid=${uid}&index=${attachment.index}`,
      { raw: true }
    );
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = attachment.name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (error) {
    toast(error.message, "error");
  }
}

// Attachment types shown in the browser; the Blob type comes from here,
// never from the message. No SVG or HTML: they can run script. Text, CSV
// and attached messages are shown as text (textContent), never as HTML.
const PREVIEW_TYPES = {
  "application/pdf": "application/pdf",
  "image/png": "image/png",
  "image/jpeg": "image/jpeg",
  "image/gif": "image/gif",
  "image/webp": "image/webp",
  "audio/mpeg": "audio/mpeg",
  "audio/mp3": "audio/mpeg",
  "audio/ogg": "audio/ogg",
  "audio/wav": "audio/wav",
  "audio/x-wav": "audio/wav",
  "audio/webm": "audio/webm",
  "video/mp4": "video/mp4",
  "video/webm": "video/webm",
  "video/ogg": "video/ogg",
};
// Mail apps often send these as application/octet-stream: go by the name.
const PREVIEW_EXTENSIONS = {
  pdf: "application/pdf",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  mp3: "audio/mpeg",
  ogg: "audio/ogg",
  wav: "audio/wav",
  mp4: "video/mp4",
  webm: "video/webm",
};
const TEXT_EXTENSIONS = new Set(["txt", "log", "md", "json", "xml", "yaml", "yml", "ini", "conf", "cfg", "toml", "properties", "js", "mjs", "ts", "py", "rb", "rs", "go", "java", "kt", "c", "h", "cpp", "hpp", "cs", "php", "sh", "ps1", "bat", "sql", "diff", "patch", "tsv"]);
// Read into memory for a preview: text kinds, then audio and video.
const TEXT_PREVIEW_BYTES = 2 * 1024 * 1024;
const MEDIA_PREVIEW_BYTES = 50 * 1024 * 1024;
const CSV_ROWS = 500;
const CSV_COLUMNS = 50;
const CSV_CELLS = 25000;

// How an attachment is previewed: {kind, blob} or null (download only).
function previewKind(attachment) {
  const type = String(attachment.type || "").toLowerCase();
  const ext = ((/\.([a-z0-9]+)$/i.exec(attachment.name || "") || [])[1] || "").toLowerCase();
  if (type === "message/rfc822" || ext === "eml") return { kind: "eml" };
  if (type === "text/csv" || ext === "csv") return { kind: "csv" };
  if (type === "text/plain" || TEXT_EXTENSIONS.has(ext)) return { kind: "text" };
  const blob = PREVIEW_TYPES[type] || PREVIEW_EXTENSIONS[ext];
  if (!blob) return null;
  const kind = blob.split("/")[0];
  return { kind: kind === "application" ? "pdf" : kind, blob };
}

// The separator the first record uses most outside quotes: comma, semicolon or tab.
function csvSeparator(text) {
  const count = { ",": 0, ";": 0, "\t": 0 };
  let quoted = false;
  for (const c of text.slice(0, 64 * 1024)) {
    if (c === '"') quoted = !quoted;
    else if (!quoted && c === "\n") break;
    else if (!quoted && c in count) count[c]++;
  }
  return Object.keys(count).reduce((best, c) => (count[c] > count[best] ? c : best), ",");
}

// CSV rows (quoted fields, "" escapes), at most CSV_ROWS rows, CSV_COLUMNS
// columns and CSV_CELLS cells; `cut` when the file has more.
function csvRows(text) {
  const sep = csvSeparator(text);
  const rows = [];
  let row = [];
  let cell = "";
  let quoted = false;
  let cells = 0;
  let cut = false;
  const endCell = () => {
    if (row.length < CSV_COLUMNS) {
      row.push(cell);
      cells++;
    } else cut = true;
    cell = "";
  };
  const endRow = () => {
    endCell();
    rows.push(row);
    row = [];
  };
  let i = 0;
  for (; i < text.length; i++) {
    if (rows.length >= CSV_ROWS || cells >= CSV_CELLS) {
      cut = cut || text.slice(i).trim() !== "";
      break;
    }
    const c = text[i];
    if (quoted) {
      if (c !== '"') cell += c;
      else if (text[i + 1] === '"') {
        cell += '"';
        i++;
      } else quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === sep) endCell();
    else if (c === "\n") endRow();
    else if (c !== "\r") cell += c;
  }
  if (i >= text.length && (cell || row.length)) endRow();
  return { rows, cut };
}

function csvTable(text) {
  const { rows, cut } = csvRows(text);
  const wrap = node("div", "web-viewer__text");
  const table = node("table", "web-viewer__table");
  rows.forEach((cells, index) => {
    const tr = node("tr");
    for (const cell of cells) tr.appendChild(node(index ? "td" : "th", "", cell));
    table.appendChild(tr);
  });
  wrap.appendChild(table);
  if (cut) wrap.appendChild(node("p", "web-setting__hint", t("Only part of the table is shown: at most {rows} rows and {columns} columns.", { rows: CSV_ROWS, columns: CSV_COLUMNS })));
  return wrap;
}

// An attached message as the server gave it: decoded headers and plain text.
function attachedMessage(data) {
  const wrap = node("div", "web-viewer__text");
  const fields = node("dl", "web-viewer__fields");
  for (const [label, value] of [[t("From"), data.from], [t("To"), data.to], [t("Cc"), data.cc], [t("Subject"), data.subject], [t("Date"), data.date]]) {
    if (value) fields.append(node("dt", "", label), node("dd", "", value));
  }
  wrap.appendChild(fields);
  wrap.appendChild(node("pre", "web-viewer__pre", data.text || t("(This message has no text.)")));
  if (data.attachments && data.attachments.length) wrap.appendChild(node("p", "web-setting__hint", t("Attachments: {names}", { names: data.attachments.join(", ") })));
  return wrap;
}

// A large modal with a close button; `onClose` runs however it closes.
function viewer(title, content, onClose) {
  const backdrop = node("div", "mt-dialog-backdrop");
  const box = node("div", "mt-dialog web-viewer");
  box.setAttribute("role", "dialog");
  box.setAttribute("aria-modal", "true");
  box.setAttribute("aria-label", title);
  const head = node("div", "mt-dialog__head");
  head.appendChild(node("h2", "mt-dialog__title", title));
  const close = node("button", "mt-icon-btn");
  close.type = "button";
  close.title = t("Close");
  close.setAttribute("aria-label", t("Close"));
  close.appendChild(icon("Close"));
  head.appendChild(close);
  const body = node("div", "mt-dialog__body web-viewer__body");
  body.appendChild(content);
  box.append(head, body);
  backdrop.appendChild(box);
  const done = () => {
    backdrop.remove();
    if (onClose) onClose();
  };
  close.addEventListener("click", done);
  backdrop.addEventListener("click", (event) => {
    if (event.target === backdrop) done();
  });
  backdrop.addEventListener("keydown", (event) => {
    if (event.key === "Escape") done();
  });
  el("web-dialog-host").appendChild(backdrop);
  close.focus();
}

async function preview(folder, uid, attachment) {
  const what = previewKind(attachment);
  if (!what) return;
  const limit = { text: TEXT_PREVIEW_BYTES, csv: TEXT_PREVIEW_BYTES, eml: TEXT_PREVIEW_BYTES, audio: MEDIA_PREVIEW_BYTES, video: MEDIA_PREVIEW_BYTES }[what.kind];
  if (limit && attachment.size > limit) {
    toast(t("This file is too large to preview. Download it instead."), "error");
    return;
  }
  const token = state.token;
  const path = `/mail/attachment?folder=${encodeURIComponent(folder)}&uid=${uid}&index=${attachment.index}`;
  let url = null;
  let view;
  try {
    if (what.kind === "eml") {
      view = attachedMessage(await api(`${path}&message=true`));
    } else {
      const bytes = await (await api(path, { raw: true })).arrayBuffer();
      if (state.token !== token) return; // signed out meanwhile
      if (what.blob) url = URL.createObjectURL(new Blob([bytes], { type: what.blob }));
      else {
        const text = new TextDecoder().decode(bytes);
        view = what.kind === "csv" ? csvTable(text) : node("pre", "web-viewer__text web-viewer__pre", text);
      }
    }
  } catch (error) {
    toast(error.message, "error");
    return;
  }
  if (state.token !== token) return;
  if (url) {
    const tag = { pdf: "iframe", image: "img", audio: "audio", video: "video" }[what.kind];
    view = document.createElement(tag);
    view.className = "web-viewer__content";
    if (tag === "iframe") view.title = attachment.name;
    else if (tag === "img") view.alt = attachment.name;
    else {
      view.controls = true;
      view.setAttribute("aria-label", attachment.name);
    }
    view.src = url;
  }
  viewer(attachment.name, view, () => url && URL.revokeObjectURL(url));
}

export async function viewSource(message) {
  const token = state.token;
  try {
    const response = await api(`/mail/source?folder=${encodeURIComponent(message.folder)}&uid=${message.uid}`, { raw: true });
    const pre = node("pre", "web-viewer__source");
    pre.textContent = await response.text();
    if (state.token !== token) return; // signed out meanwhile
    viewer(t("Message source"), pre);
  } catch (error) {
    toast(error.message, "error");
  }
}

export function downloadEml(message) {
  const name = (message.subject || "").replace(/[\\/:*?"<>|\u0000-\u001f]/g, "").trim() || "message";
  download(message.uid, { name: `${name}.eml` }, `/mail/source?folder=${encodeURIComponent(message.folder)}&uid=${message.uid}&download=true`);
}

// Tasks have no link field: the note carries this fixed (untranslated)
// line, uid then folder, which the task details turn into "Open message".
export const TASK_MAIL = /^rmail-message: (\d+) (.+)$/m;

export function createTaskFrom(message) {
  if (state.shared) return;
  const form = node("div");
  const title = node("input", "mt-input");
  title.maxLength = 250;
  title.value = (message.subject || t("(no subject)")).slice(0, 250);
  const due = node("input", "mt-input");
  due.type = "date";
  form.append(labelled(t("Title"), title), labelled(t("Due date"), due));
  dialog(t("Create task"), form, t("Create"), async () => {
    const summary = title.value.trim();
    if (!summary) return false;
    const notes = `${t("From {sender}", { sender: (message.from || "").slice(0, 500) })}\nrmail-message: ${message.uid} ${state.folder}`;
    try {
      await api("/tasks", { method: "POST", body: { summary, due: due.value || null, notes } });
      toast(t("Task created."));
    } catch (error) {
      toast(error.message, "error");
      return false;
    }
  });
  title.focus();
  title.select();
}

export async function openLinkedMessage(uid, folder) {
  showView("mail");
  const target = findFolder(folder);
  if (!target) {
    toast(t("The folder {folder} no longer exists.", { folder }), "error");
    return;
  }
  await openFolder(target.name);
  // Someone went elsewhere meanwhile: the same uid there is another message.
  if (state.folder !== target.name || el("web-view")) return;
  // A moved or deleted message: openMessage reports that it is not found.
  openMessage(uid);
}

// Block: an inbox rule "From contains <address> -> Delete" ahead of the
// others, then the message (optionally every one from the sender in this
// folder) to Junk. Unblocking is removing that rule in Settings.
export async function blockSender(address, uid, folder = state.folder) {
  if (state.shared) return;
  // Fixed now (or the message's own folder): the user may switch folders while this waits.
  let settings;
  try {
    settings = await api("/mail/settings");
  } catch (error) {
    toast(error.message, "error");
    return;
  }
  if (settings.custom_script) {
    toast(t("Your filters are a hand-written Sieve script, which blocking would replace. Add the block to the script in Settings instead."), "error");
    return;
  }
  const lower = address.toLowerCase();
  const rules = settings.rules || [];
  // An earlier block of the same address (also an old single-condition or
  // turned-off one) is replaced by the new rule at the front, not repeated.
  const isBlock = (r) => {
    const conditions = r.conditions && r.conditions.length ? r.conditions : [{ field: r.field, contains: r.contains }];
    return r.action === "delete" && conditions.length === 1 && conditions[0].field === "from" && String(conditions[0].contains).toLowerCase() === lower;
  };
  const exists = rules.some(isBlock);
  // The cap counts rules that are turned off too.
  if (!exists && rules.length >= 50) {
    toast(t("You already have 50 rules, the most allowed. Remove one in Settings first."), "error");
    return;
  }
  const box = node("div");
  box.appendChild(node("p", "", t("Mail from {address} will be deleted when it arrives, and this message moves to Junk. To unblock, remove the rule in Settings.", { address })));
  const all = node("input");
  all.type = "checkbox";
  const allRow = node("label", "web-setting");
  allRow.append(all, node("span", "", t("Also move every message from {address} in this folder to Junk", { address })));
  box.appendChild(allRow);
  dialog(t("Block sender"), box, t("Block"), async () => {
    try {
      const rule = { conditions: [{ field: "from", contains: address }], action: "delete" };
      await api("/mail/settings", { method: "PUT", body: { vacation: settings.vacation, rules: [rule, ...rules.filter((r) => !isBlock(r))], spam_to_junk: settings.spam_to_junk } });
      let uids = [uid];
      if (all.checked) {
        const found = await api(`/mail/search?folder=${encodeURIComponent(folder)}&q=${encodeURIComponent(`from:${address}`)}`);
        const same = found.messages.filter((m) => addressesOf(m.from).some((a) => a.toLowerCase() === lower)).map((m) => m.uid);
        uids = [...new Set([uid, ...same])].slice(0, 1000);
      }
      const done = t("Blocked {address}.", { address });
      if (folder.toLowerCase() === "junk") toast(done);
      else moveTo("Junk", done, uids, folder);
    } catch (error) {
      toast(error.message, "error");
      return false;
    }
  });
}

// RFC 8058 one-click: the server POSTs to the sender's (DKIM-covered) link
// after the user confirms; then offer to block the sender or move the mail to Junk.
function oneClickUnsubscribe(data) {
  const folder = data.folder || state.folder;
  const sender = data.from_address || data.from || "";
  const ask = node("p", "", t("Unsubscribe from {sender}? Rmail asks the sender's mailing list server to remove you; no page opens.", { sender }));
  dialog(t("Unsubscribe"), ask, t("Unsubscribe"), async () => {
    try {
      await api("/mail/unsubscribe", { method: "POST", body: { folder, uid: data.uid } });
    } catch (error) {
      // The sender's page or mailto link still works.
      toast(error.message, "error");
      unsubscribeFrom(data.unsubscribe);
      return;
    }
    const done = node("div");
    done.appendChild(node("p", "", t("You are unsubscribed. Mail already on its way may still arrive.")));
    if (data.from_address && !state.shared) {
      const block = node("button", "mt-btn", t("Block sender"));
      block.type = "button";
      block.addEventListener("click", () => {
        block.closest(".mt-dialog-backdrop").remove();
        blockSender(data.from_address, data.uid, folder);
      });
      done.appendChild(block);
    }
    if (folder.toLowerCase() === "junk") toast(t("Unsubscribed."));
    else dialog(t("Unsubscribed"), done, t("Move to Junk"), () => moveTo("Junk", t("Moved to Junk."), [data.uid], folder));
  });
}

// List-Unsubscribe: a mailto link opens a prefilled message, an https link
// opens in a new tab. The server never fetches either.
function unsubscribeFrom(links) {
  if (links.mailto) {
    try {
      const url = new URL(links.mailto);
      // RFC 6068 also allows the recipients in a "to" field: mailto:?to=a@b.
      const to = [decodeURIComponent(url.pathname), url.searchParams.get("to")].filter(Boolean).join(", ");
      if (!to) throw new Error("no recipient");
      openCompose("new", { to, subject: url.searchParams.get("subject") || "unsubscribe", text: url.searchParams.get("body") || "" });
      return;
    } catch (_) {
      // A broken or empty mailto link: try the web link.
    }
  }
  let url = null;
  try {
    url = links.https ? new URL(links.https) : null;
  } catch (_) {
    url = null;
  }
  if (url && url.protocol === "https:") {
    // The sender picked the link: show where it goes and open it only when confirmed.
    const ask = node("p", "", t("Open the sender's unsubscribe page? {url}", { url: url.href }));
    ask.style.overflowWrap = "anywhere";
    dialog(t("Unsubscribe"), ask, t("Open page"), () => {
      window.open(url.href, "_blank", "noopener");
    });
  } else toast(t("This message has no usable unsubscribe link."), "error");
}

// Mark each occurrence of the search terms (the server's plain words and
// phrases, folded as the server matched them: case, accents, from a word's
// start) by splitting text nodes; no HTML is parsed.
// At most this many marks: a one-letter term in a huge body would freeze the tab.
const MAX_MARKS = 1000;
function highlight(root, terms) {
  const needles = (terms || []).map((term) => fold(term.trim())).filter(Boolean);
  if (!needles.length) return;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const texts = [];
  for (let item = walker.nextNode(); item; item = walker.nextNode()) texts.push(item);
  let left = MAX_MARKS;
  for (const item of texts) {
    if (left <= 0) break;
    const value = item.nodeValue;
    // The folded text, and for each of its code units the source character's
    // start and end, so a match ending inside "ß"→"ss" still marks the ß.
    let folded = "";
    const starts = [];
    const ends = [];
    let index = 0;
    for (const char of value) {
      const part = fold(char);
      for (let i = 0; i < part.length; i++) {
        starts.push(index);
        ends.push(index + char.length);
      }
      folded += part;
      index += char.length;
    }
    // Every term's matches in this node first, then one split: an earlier
    // mark must not make a later term's match look like a word start.
    const ranges = [];
    for (const needle of needles) {
      const anywhere = !wordChar(needle, 0) || unspaced(needle, 0);
      for (let at = folded.indexOf(needle); at >= 0; at = folded.indexOf(needle, at + 1)) {
        if (anywhere || at === 0 || !wordChar(folded, before(folded, at))) {
          ranges.push([starts[at], ends[at + needle.length - 1]]);
        }
      }
    }
    if (!ranges.length) continue;
    ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
    const parts = document.createDocumentFragment();
    let from = 0;
    for (const [start, end] of ranges) {
      if (start < from || left <= 0) continue;
      parts.append(value.slice(from, start), node("mark", "", value.slice(start, end)));
      left--;
      from = end;
    }
    parts.append(value.slice(from));
    item.replaceWith(parts);
  }
}

// As the server's `has_word` (webmail/list.rs): whole code points, and
// scripts written without spaces match anywhere.
const WORD = /[\p{L}\p{N}]/u;
const UNSPACED = /[\p{scx=Han}\p{scx=Hiragana}\p{scx=Katakana}\p{scx=Hangul}\p{scx=Thai}\p{scx=Lao}\p{scx=Khmer}\p{scx=Myanmar}]/u;
const codePoint = (text, at) => String.fromCodePoint(text.codePointAt(at));
const wordChar = (text, at) => WORD.test(codePoint(text, at));
const unspaced = (text, at) => UNSPACED.test(codePoint(text, at));
// Index of the code point before `at` (a surrogate pair counts as one).
function before(text, at) {
  const low = text.charCodeAt(at - 1);
  return at >= 2 && low >= 0xdc00 && low <= 0xdfff ? at - 2 : at - 1;
}
