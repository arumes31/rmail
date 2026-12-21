// Rmail web client: compose. An ES module; web.js loads every module, then starts them.
import { LOCALE, api, el, icon, localSetting, node, shared, state, t, toast } from "/assets/web-core.js";
import { loadFolders } from "/assets/web-folders.js";
import { openFolder } from "/assets/web-list.js";
import { formatSize } from "/assets/web-reader.js";
import { closeMenus, placeMenu } from "/assets/web-commands.js";
import { askText, dialog } from "/assets/web-folderadmin.js";
import { loadContacts } from "/assets/web-calendar.js";
// ---- compose -------------------------------------------------------------

// The compose pane docks right: its left edge drags (or arrow keys) to resize.
function composeResizer(pane) {
  const key = "rmail.web.pane.compose";
  const handle = node("div", "web-compose__resize");
  handle.tabIndex = 0;
  handle.setAttribute("role", "separator");
  handle.setAttribute("aria-orientation", "vertical");
  handle.setAttribute("aria-label", t("Resize compose pane"));
  const width = () => Math.round(pane.getBoundingClientRect().width);
  const set = (value, save) => {
    const px = Math.round(Math.max(420, Math.min(window.innerWidth - 120, value)));
    pane.style.setProperty("--compose-width", `${px}px`);
    handle.setAttribute("aria-valuenow", String(px));
    if (save) localSetting(key, String(px));
  };
  const saved = Number(localSetting(key));
  if (saved) set(saved);
  handle.addEventListener("pointerdown", (event) => {
    event.preventDefault();
    handle.setPointerCapture(event.pointerId);
    const move = (e) => set(window.innerWidth - e.clientX);
    const end = () => {
      handle.removeEventListener("pointermove", move);
      handle.removeEventListener("pointerup", end);
      handle.removeEventListener("pointercancel", end);
      set(width(), true);
    };
    handle.addEventListener("pointermove", move);
    handle.addEventListener("pointerup", end);
    handle.addEventListener("pointercancel", end);
  });
  handle.addEventListener("keydown", (event) => {
    const step = { ArrowLeft: 16, ArrowRight: -16 }[event.key];
    if (!step) return;
    event.preventDefault();
    set(width() + step, true);
  });
  return handle;
}


// Display names may be quoted and hold commas ("Doe, Jane" <j@x>).
export function addressesOf(value) {
  return ((value || "").match(/(?:"[^"]*"|[^,;])+/g) || [])
    .map((part) => {
      const match = part.match(/<([^>]+)>/);
      return (match ? match[1] : part).trim();
    })
    .filter(Boolean);
}

function quote(message) {
  const lines = (message.text || "").split(/\r?\n/).map((line) => `> ${line}`);
  return `\n\n${t("On {date}, {from} wrote:", { date: message.date, from: message.from })}\n${lines.join("\n")}`;
}

function prefixed(prefix, subject) {
  const clean = subject || "";
  return clean.toLowerCase().startsWith(prefix.toLowerCase()) ? clean : `${prefix} ${clean}`;
}

// ---- rich text: the allowlist the server applies too (sanitize_html) ------

const HTML_TAGS = new Set(["a", "b", "strong", "i", "em", "u", "s", "strike", "br", "p", "div", "span", "blockquote", "ul", "ol", "li", "pre", "code", "hr", "h1", "h2", "h3", "h4", "img", "table", "thead", "tbody", "tr", "td", "th", "sub", "sup"]);
const HTML_DROP = new Set(["script", "style", "head", "title", "iframe", "object", "embed", "noscript", "template", "textarea", "select", "svg", "math", "xmp", "noembed", "noframes", "plaintext"]);
const URL_OK = /^(https?:\/\/|mailto:)/i;
const IMAGE_OK = /^(cid:|data:image\/(png|jpeg|gif|webp);base64,)/i;
// Base64 grows attachments by ~37 %; the server takes 35 MB of files.
const MAX_ATTACH_BYTES = 35 * 1024 * 1024;

function keptAttribute(tag, name, value) {
  if (tag === "a" && name === "href") return URL_OK.test(value);
  if (tag === "img" && name === "src") return IMAGE_OK.test(value);
  if (tag === "img" && name === "alt") return true;
  const number = (tag === "img" && (name === "width" || name === "height")) || ((tag === "td" || tag === "th") && (name === "colspan" || name === "rowspan"));
  return number && /^\d{1,4}$/.test(value);
}

// Untrusted HTML (a quoted original, a draft, a paste) as a fragment of
// allowlisted elements built here; no markup string is ever parsed into the page.
function sanitizeHtml(html) {
  const source = new DOMParser().parseFromString(html, "text/html");
  const out = document.createDocumentFragment();
  const copy = (from, to) => {
    for (const child of from.childNodes) {
      if (child.nodeType === Node.TEXT_NODE) {
        to.appendChild(document.createTextNode(child.data));
        continue;
      }
      if (child.nodeType !== Node.ELEMENT_NODE || HTML_DROP.has(child.localName)) continue;
      const tag = child.localName;
      if (!HTML_TAGS.has(tag) || child.namespaceURI !== "http://www.w3.org/1999/xhtml") {
        copy(child, to);
        continue;
      }
      const element = document.createElement(tag);
      for (const attribute of child.attributes) {
        const value = attribute.value.trim();
        if (keptAttribute(tag, attribute.name, value)) element.setAttribute(attribute.name, value);
      }
      if (tag === "img" && !element.hasAttribute("src")) continue; // a remote image: dropped
      if (tag === "a") element.rel = "noopener noreferrer";
      copy(child, element);
      to.appendChild(element);
    }
  };
  copy(source.body, out);
  return out;
}

// Plain text as editor content: one text node per line.
function textFragment(text) {
  const out = document.createDocumentFragment();
  (text || "").split(/\r?\n/).forEach((line, index) => {
    if (index) out.appendChild(document.createElement("br"));
    if (line) out.appendChild(document.createTextNode(line));
  });
  return out;
}

// The plain-text part of the editor's content: lists as "-" / "1.",
// quotes as "> ", links with their address.
function editorText(root) {
  const block = (text) => `\n${text.replace(/^\n+|\n+$/g, "")}\n`;
  const walk = (parent) => [...parent.childNodes].map((child) => {
    if (child.nodeType === Node.TEXT_NODE) return child.data.replace(/[ \t\r\n]+/g, " ");
    if (child.nodeType !== Node.ELEMENT_NODE) return "";
    const tag = child.localName;
    const inner = walk(child);
    if (tag === "br") return "\n";
    if (tag === "hr") return "\n----\n";
    if (tag === "li") {
      const parent = child.parentElement;
      const number = [...parent.children].filter((c) => c.localName === "li").indexOf(child) + 1;
      return `${parent.localName === "ol" ? `${number}.` : "-"} ${inner.trim()}\n`;
    }
    if (tag === "blockquote") return block(inner.trim().split("\n").map((line) => `> ${line}`).join("\n"));
    if (tag === "a") {
      const href = child.getAttribute("href") || "";
      return href && !href.startsWith("mailto:") && href !== inner.trim() ? `${inner} <${href}>` : inner;
    }
    if (tag === "td" || tag === "th") return `${inner} `;
    if (/^(p|div|ul|ol|pre|h[1-4]|table|tr)$/.test(tag)) return block(inner);
    return inner;
  }).join("");
  return walk(root).replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").replace(/^\n+|\s+$/g, "");
}

// "Name <a@b>, c@d" (display names may be quoted and hold commas).
function splitRecipients(value) {
  return ((value || "").match(/(?:"[^"]*"|[^,;])+/g) || []).map((part) => {
    const match = /^(.*?)<([^<>]+)>\s*$/.exec(part.trim());
    const address = (match ? match[2] : part).trim();
    const name = match ? match[1].trim().replace(/^"|"$/g, "") : "";
    return { name, address };
  }).filter((r) => r.address.includes("@"));
}

// Whether `address` is a contact or someone the user wrote to; null when
// that cannot be told (a failed load shows no "first message" banner).
// shortcut: "wrote to" is the To of the newest 200 Sent messages (as for
// suggestions); a bounded server lookup would cover all of Sent.
export function knownSender(address) {
  if (!shared.knownSenders) {
    shared.knownSenders = Promise.all([api("/contacts"), api("/mail/messages?folder=Sent&limit=200")])
      .then(([contacts, sent]) => {
        const known = new Set();
        for (const c of contacts.contacts || []) {
          for (const a of [c.email, ...(c.emails || []).map((e) => e.value)]) if (a) known.add(a.toLowerCase());
        }
        for (const m of sent.messages || []) for (const r of splitRecipients(m.to)) known.add(r.address.toLowerCase());
        return known;
      })
      .catch(() => {
        shared.knownSenders = null;
        return null;
      });
  }
  return shared.knownSenders.then((known) => (known ? known.has(address) : null));
}

// Suggestions: contacts, then people the user wrote to recently (the To of
// the newest Sent mail, read once per sign-in).
async function recipientCandidates() {
  if (!shared.recentRecipients) {
    shared.recentRecipients = api("/mail/messages?folder=Sent&limit=200")
      .then((data) => data.messages.flatMap((m) => splitRecipients(m.to)))
      .catch(() => []);
  }
  const contacts = shared.contactsCache.length ? shared.contactsCache : await loadContacts().catch(() => []);
  const seen = new Set();
  const out = [];
  for (const r of [...contacts.filter((c) => c.email).map((c) => ({ name: c.name || "", address: c.email })), ...(await shared.recentRecipients)]) {
    const key = r.address.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(r);
  }
  return out;
}

// A To/Cc/Bcc field as an ARIA combobox with a suggestion listbox. With
// `search`, the field is the search box: a from:/to:/cc: word being typed
// gets suggestions, and choosing one completes that word.
let suggestCount = 0;
const SEARCH_ADDRESS = /(^|\s)(from|to|cc):"?([^\s"]*)$/i;
export function attachSuggestions(input, search) {
  const box = node("ul", "web-suggest");
  box.id = `web-suggest-${++suggestCount}`;
  box.setAttribute("role", "listbox");
  box.setAttribute("aria-label", t("Suggestions"));
  box.hidden = true;
  input.setAttribute("role", "combobox");
  input.setAttribute("aria-autocomplete", "list");
  input.setAttribute("aria-expanded", "false");
  input.setAttribute("aria-controls", box.id);
  input.autocomplete = "off";
  input.parentElement.appendChild(box);
  let items = [];
  let active = -1;
  const label = (r) => (!r.name ? r.address : /[,;"]/.test(r.name) ? `"${r.name.replace(/"/g, "")}" <${r.address}>` : `${r.name} <${r.address}>`);
  const close = () => {
    box.hidden = true;
    items = [];
    active = -1;
    input.setAttribute("aria-expanded", "false");
    input.removeAttribute("aria-activedescendant");
  };
  const mark = () => {
    [...box.children].forEach((option, index) => option.setAttribute("aria-selected", String(index === active)));
    if (active >= 0) input.setAttribute("aria-activedescendant", box.children[active].id);
    else input.removeAttribute("aria-activedescendant");
  };
  const choose = (r) => {
    const head = input.value.replace(/[^,;]*$/, "");
    if (search) input.value = input.value.replace(SEARCH_ADDRESS, (_, space, key) => `${space}${key}:${r.address} `);
    else input.value = `${head}${head && !/\s$/.test(head) ? " " : ""}${label(r)}, `;
    close();
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.focus();
  };
  input.addEventListener("input", async (event) => {
    if (event.isTrusted === false) return;
    const word = search && input.value.match(SEARCH_ADDRESS);
    if (search && !word) return close();
    const typed = (search ? word[3] : input.value.split(/[,;]/).pop()).trim().toLowerCase();
    if (!typed) return close();
    const taken = new Set(search ? [] : addressesOf(input.value).map((a) => a.toLowerCase()));
    const all = await recipientCandidates();
    items = all
      .filter((r) => !taken.has(r.address.toLowerCase()) || r.address.toLowerCase() === typed)
      .filter((r) => r.address.toLowerCase().includes(typed) || r.name.toLowerCase().includes(typed))
      .slice(0, 8);
    box.textContent = "";
    items.forEach((r, index) => {
      const option = node("li", "web-suggest__item", label(r));
      option.id = `${box.id}-${index}`;
      option.setAttribute("role", "option");
      option.addEventListener("mousedown", (e) => {
        e.preventDefault();
        choose(r);
      });
      box.appendChild(option);
    });
    // The search box: Enter searches unless a suggestion was picked with the arrows.
    active = items.length && !search ? 0 : -1;
    box.hidden = !items.length;
    input.setAttribute("aria-expanded", String(Boolean(items.length)));
    mark();
  });
  input.addEventListener("keydown", (event) => {
    if (box.hidden) return;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const down = event.key === "ArrowDown";
      // Nothing picked yet: down takes the first, up the last.
      active = active < 0 ? (down ? 0 : items.length - 1) : (active + (down ? 1 : -1) + items.length) % items.length;
      mark();
    } else if (event.key === "Enter" && active >= 0) {
      event.preventDefault();
      choose(items[active]);
    } else if (event.key === "Escape") {
      event.stopPropagation();
      close();
    }
  });
  input.addEventListener("blur", close);
}

// Send later and snooze: quick picks or a picked time (local time).
export function morningIn(days) {
  const at = new Date();
  at.setDate(at.getDate() + days);
  at.setHours(8, 0, 0, 0);
  return at;
}

function localInputValue(date) {
  const pad = (n) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export const nextMonday = () => morningIn(((8 - new Date().getDay()) % 7) || 7);

function sendLaterMenu(anchor, run) {
  const entries = [
    [t("In 1 hour"), new Date(Date.now() + 3600000)],
    [t("Tomorrow 8:00"), morningIn(1)],
    [t("Monday 8:00"), nextMonday()],
  ];
  timeMenu(anchor, entries, { title: t("Send later"), action: t("Schedule"), days: 30 }, run);
}

// A menu of `entries` ([label, date]) and "Pick date and time…", which asks
// for a time within `days` days; `run(date)` gets the choice.
export function timeMenu(anchor, entries, { title, action, days }, run, at = null) {
  closeMenus();
  const menu = node("div", "mt-flyout mt-flyout--context");
  menu.id = "web-more-menu";
  menu.setAttribute("role", "menu");
  const when = (date) => date.toLocaleString(LOCALE, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  for (const [label, date] of entries) {
    const item = node("button", "mt-flyout__item", `${label} · ${when(date)}`);
    item.type = "button";
    item.setAttribute("role", "menuitem");
    item.addEventListener("click", () => {
      closeMenus();
      run(date);
    });
    menu.appendChild(item);
  }
  const pick = node("button", "mt-flyout__item", t("Pick date and time…"));
  pick.type = "button";
  pick.setAttribute("role", "menuitem");
  pick.addEventListener("click", () => {
    closeMenus();
    const field = node("input", "mt-input");
    field.type = "datetime-local";
    field.min = localInputValue(new Date());
    field.max = localInputValue(new Date(Date.now() + days * 86400000));
    field.value = localInputValue(morningIn(1));
    dialog(title, field, action, (value) => {
      const date = new Date(value);
      if (!(date > new Date()) || date - new Date() > days * 86400000) {
        toast(t("Choose a time within the next {days} days.", { days }), "error");
        return false;
      }
      run(date);
    });
  });
  menu.appendChild(pick);
  placeMenu(menu, anchor, at, 260);
  menu.querySelector("button").focus();
}

// `preset` fills in fields of a new message ({to, subject, text}). Mode
// "draft" edits the draft open in the reading pane.
export function openCompose(mode, preset) {
  // Shared mailboxes are read-only: no sending as them, no replies from them.
  if (state.shared) return toast(t("Switch to your own mailbox to write mail."), "error");
  closeCompose();
  const original = mode === "new" ? null : shared.current;
  const draft = { to: "", cc: "", subject: "", text: "", inReplyTo: "", references: "", forward: null, ...preset };
  // The rich editor starts from sanitised HTML: the quoted original or the draft.
  let richStart = null;
  if (original && mode === "draft") {
    draft.to = original.to || "";
    draft.cc = original.cc || "";
    draft.subject = original.subject || "";
    draft.text = original.text || "";
    draft.inReplyTo = original.in_reply_to || "";
    draft.references = original.references || "";
    // Its attachments go along from the saved draft (replaced on save).
    if (original.attachments.length) {
      draft.forward = { folder: original.folder, uid: original.uid, attachments: [...original.attachments], fromDraft: true };
    }
    richStart = original.html ? sanitizeHtml(original.html) : textFragment(original.text);
  } else if (original) {
    const quoted = document.createElement("blockquote");
    quoted.appendChild(original.html ? sanitizeHtml(original.html) : textFragment(original.text));
    richStart = document.createDocumentFragment();
    if (mode === "forward") {
      draft.forward = { folder: original.folder, uid: original.uid, attachments: original.attachments };
      draft.subject = prefixed("Fw:", original.subject);
      const forwarded = t("---------- Forwarded message ----------\nFrom: {from}\nDate: {date}\nSubject: {subject}\nTo: {to}\n\n", { from: original.from, date: original.date, subject: original.subject, to: original.to });
      draft.text = `\n\n${forwarded}${original.text || ""}`;
      quoted.prepend(textFragment(forwarded));
    } else {
      const own = state.address.toLowerCase();
      draft.to = addressesOf(original.reply_to || original.from).join(", ");
      if (mode === "reply-all") {
        draft.cc = addressesOf(`${original.to},${original.cc}`)
          .filter((a) => a.toLowerCase() !== own && !draft.to.toLowerCase().includes(a.toLowerCase()))
          .join(", ");
      }
      draft.subject = prefixed("Re:", original.subject);
      draft.text = quote(original);
      draft.inReplyTo = original.message_id || "";
      draft.references = original.message_id || "";
      richStart.appendChild(node("div", "", t("On {date}, {from} wrote:", { date: original.date, from: original.from })));
    }
    richStart.appendChild(quoted);
  }

  const pane = node("section", "web-compose");
  pane.id = "web-compose";
  pane.setAttribute("aria-label", t("New message"));
  pane.appendChild(composeResizer(pane));
  const head = node("header", "web-compose__head");
  head.appendChild(node("h2", "", mode === "new" ? t("New message") : draft.subject));
  const headActions = node("div", "web-compose__headactions");
  const close = node("button", "web-compose__headbtn");
  close.type = "button";
  close.title = t("Save and close");
  close.setAttribute("aria-label", t("Save and close"));
  close.appendChild(icon("Close"));
  headActions.appendChild(close);
  head.appendChild(headActions);
  pane.appendChild(head);

  const fields = node("div", "web-compose__fields");
  const field = (label, value, extra) => {
    const row = node("label", "web-compose__field");
    row.appendChild(node("span", "web-compose__label", label));
    const input = node("input", `web-compose__input${extra || ""}`);
    input.value = value;
    input.setAttribute("aria-label", label);
    row.appendChild(input);
    fields.appendChild(row);
    return input;
  };
  const fromRow = node("label", "web-compose__field");
  fromRow.appendChild(node("span", "web-compose__label", t("From")));
  const fromSelect = node("select", "mt-select");
  fromSelect.setAttribute("aria-label", t("From"));
  fromRow.appendChild(fromSelect);
  fields.appendChild(fromRow);
  api("/mail/identities")
    .then((data) => {
      for (const identity of data.identities) {
        const option = node("option", "", identity);
        option.value = identity;
        fromSelect.appendChild(option);
      }
      // An undone send comes back with the identity it was sent as.
      if (draft.from && data.identities.includes(draft.from)) fromSelect.value = draft.from;
      fromRow.hidden = data.identities.length < 2;
    })
    .catch(() => {
      fromRow.hidden = true;
    });
  const to = field(t("To"), draft.to);
  const cc = field(t("Cc"), draft.cc);
  const bcc = field(t("Bcc"), draft.bcc || "");
  for (const input of [to, cc, bcc]) attachSuggestions(input);
  const subject = field(t("Subject"), draft.subject, " web-compose__input--subject");
  pane.appendChild(fields);

  // Rich editor (default) or plain text, remembered per browser.
  let plain = localSetting("rmail.web.compose.plain") === "1";
  try {
    document.execCommand("styleWithCSS", false, false);
  } catch (_) {
    // Older engines: tags are the default anyway.
  }
  const toolbar = node("div", "web-compose__format");
  toolbar.setAttribute("role", "toolbar");
  toolbar.setAttribute("aria-label", t("Formatting"));
  const editor = node("div", "web-compose__body web-compose__editor");
  editor.contentEditable = "true";
  editor.setAttribute("role", "textbox");
  editor.setAttribute("aria-multiline", "true");
  editor.setAttribute("aria-label", t("Message body"));
  const format = (command, value) => {
    editor.focus();
    document.execCommand(command, false, value);
    editor.dispatchEvent(new Event("input", { bubbles: true }));
  };
  const insertLink = () => {
    const selection = window.getSelection();
    const range = selection.rangeCount && editor.contains(selection.anchorNode) ? selection.getRangeAt(0).cloneRange() : null;
    askText(t("Link address"), "https://", t("Insert"), (url) => {
      if (!URL_OK.test(url)) {
        toast(t("Use an http, https or mailto address."), "error");
        return false;
      }
      editor.focus();
      if (range) {
        selection.removeAllRanges();
        selection.addRange(range);
      }
      if (range && !range.collapsed) {
        format("createLink", url);
      } else {
        const link = document.createElement("a");
        link.href = url;
        link.textContent = url;
        if (range) {
          range.insertNode(link);
        } else {
          const fallback = document.createRange();
          fallback.selectNodeContents(editor);
          fallback.collapse(false);
          fallback.insertNode(link);
        }
        editor.dispatchEvent(new Event("input", { bubbles: true }));
      }
    });
  };
  const TOOLS = [
    ["B", t("Bold (Ctrl+B)"), () => format("bold"), "web-formatbtn--bold"],
    ["I", t("Italic (Ctrl+I)"), () => format("italic"), "web-formatbtn--italic"],
    ["U", t("Underline (Ctrl+U)"), () => format("underline"), "web-formatbtn--underline"],
    null,
    ["•", t("Bulleted list"), () => format("insertUnorderedList")],
    ["1.", t("Numbered list"), () => format("insertOrderedList")],
    ["❝", t("Quote"), () => format("formatBlock", "blockquote")],
    null,
    [null, t("Link"), insertLink, "", "Link"],
    ["T̸", t("Clear formatting"), () => {
      format("removeFormat");
      format("unlink");
      format("formatBlock", "div");
    }],
  ];
  for (const tool of TOOLS) {
    if (!tool) {
      toolbar.appendChild(node("span", "web-compose__formatdivider"));
      continue;
    }
    const [glyph, label, run, extra, iconName] = tool;
    const button = node("button", `web-formatbtn ${extra || ""}`);
    button.type = "button";
    button.title = label;
    button.setAttribute("aria-label", label);
    button.appendChild(iconName ? icon(iconName) : node("span", "", glyph));
    button.firstChild.setAttribute("aria-hidden", "true");
    // Keep the editor's selection when the button is pressed.
    button.addEventListener("mousedown", (event) => event.preventDefault());
    button.addEventListener("click", run);
    toolbar.appendChild(button);
  }
  editor.addEventListener("keydown", (event) => {
    if (!(event.ctrlKey || event.metaKey) || event.altKey) return;
    const command = { b: "bold", i: "italic", u: "underline" }[event.key.toLowerCase()];
    if (!command) return;
    event.preventDefault();
    format(command);
  });
  const body = node("textarea", "web-compose__body");
  body.setAttribute("aria-label", t("Message body"));
  const signature = state.signature ? `\n\n-- \n${state.signature}` : "";
  if (mode === "draft") {
    body.value = draft.text;
    editor.appendChild(richStart);
  } else {
    body.value = `${signature}${draft.text}`;
    editor.appendChild(document.createElement("br"));
    if (signature) editor.appendChild(textFragment(signature));
    if (richStart) editor.appendChild(richStart);
  }
  pane.append(toolbar, editor, body);

  // Attachments: picked, dropped or pasted (non-image) files.
  const attached = [];
  const files = node("input");
  files.type = "file";
  files.multiple = true;
  files.hidden = true;
  const attachList = node("div", "web-attachments");
  const inlineBytes = () => [...editor.querySelectorAll("img")].reduce((sum, img) => sum + Math.floor(((img.getAttribute("src") || "").length * 3) / 4), 0);
  const roomFor = (bytes) => {
    const used = attached.reduce((sum, file) => sum + file.size, 0) + inlineBytes();
    if (used + bytes <= MAX_ATTACH_BYTES) return true;
    toast(t("Attachments can be at most 35 MB in total."), "error");
    return false;
  };
  const renderAttached = () => {
    attachList.textContent = "";
    attached.forEach((file, index) => {
      const chip = node("span", "web-attachment");
      chip.appendChild(icon("Attach"));
      chip.appendChild(node("span", "web-attachment__name", file.name));
      chip.appendChild(node("span", "web-attachment__size", formatSize(file.size)));
      const remove = node("button", "mt-icon-btn web-attachment__remove");
      remove.type = "button";
      remove.title = t("Remove {name}", { name: file.name });
      remove.setAttribute("aria-label", t("Remove {name}", { name: file.name }));
      remove.appendChild(icon("Cancel"));
      remove.addEventListener("click", () => {
        attached.splice(index, 1);
        renderAttached();
        markDirty();
      });
      chip.appendChild(remove);
      attachList.appendChild(chip);
    });
  };
  const addFiles = (list) => {
    for (const file of list) {
      if (!roomFor(file.size)) break;
      attached.push(file);
    }
    renderAttached();
    markDirty();
  };
  files.addEventListener("change", () => {
    addFiles(files.files);
    files.value = "";
  });
  pane.appendChild(attachList);

  // Drop files anywhere on the compose window to attach them.
  const dropZone = node("div", "web-compose__drop", t("Drop files to attach"));
  dropZone.hidden = true;
  pane.appendChild(dropZone);
  let dragDepth = 0;
  const carriesFiles = (event) => [...(event.dataTransfer?.types || [])].includes("Files");
  pane.addEventListener("dragenter", (event) => {
    if (!carriesFiles(event)) return;
    event.preventDefault();
    dragDepth += 1;
    dropZone.hidden = false;
  });
  pane.addEventListener("dragover", (event) => {
    if (carriesFiles(event)) event.preventDefault();
  });
  pane.addEventListener("dragleave", () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (!dragDepth) dropZone.hidden = true;
  });
  pane.addEventListener(
    "drop",
    (event) => {
      if (!carriesFiles(event)) return;
      event.preventDefault();
      event.stopPropagation();
      dragDepth = 0;
      dropZone.hidden = true;
      addFiles(event.dataTransfer.files);
    },
    true,
  );

  // Paste: images become inline images (sent as Content-ID parts), HTML is
  // sanitised, plain text stays the browser's.
  editor.addEventListener("paste", (event) => {
    const data = event.clipboardData;
    if (!data) return;
    const images = [...data.files].filter((file) => /^image\/(png|jpeg|gif|webp)$/.test(file.type));
    const html = data.getData("text/html");
    if (!images.length && !html) return;
    event.preventDefault();
    if (images.length) {
      for (const file of images) {
        if (!roomFor(file.size)) break;
        const reader = new FileReader();
        reader.onload = () => format("insertImage", String(reader.result));
        reader.readAsDataURL(file);
      }
      return;
    }
    const selection = window.getSelection();
    if (!selection.rangeCount) return;
    const range = selection.getRangeAt(0);
    range.deleteContents();
    const fragment = sanitizeHtml(html);
    const last = fragment.lastChild;
    range.insertNode(fragment);
    if (last) {
      range.setStartAfter(last);
      range.collapse(true);
      selection.removeAllRanges();
      selection.addRange(range);
    }
    editor.dispatchEvent(new Event("input", { bubbles: true }));
  });

  // Forwarding: the original's attachments go along unless unticked. A
  // draft being edited keeps its attachments (no choice to make).
  const keepOriginal = node("input");
  keepOriginal.type = "checkbox";
  keepOriginal.checked = true;
  const originalList = node("div", "web-attachments");
  const renderOriginal = () => {
    originalList.textContent = "";
    if (!draft.forward || !draft.forward.attachments.length) return;
    if (draft.forward.fromDraft) {
      originalList.appendChild(node("span", "web-setting__label", t("Attachments:")));
    } else {
      const label = node("label", "web-setting");
      label.append(keepOriginal, node("span", "web-setting__label", ` ${t("Include the original attachments:")}`));
      originalList.appendChild(label);
    }
    for (const attachment of draft.forward.attachments) {
      const chip = node("span", "web-attachment");
      chip.appendChild(icon("Attach"));
      chip.appendChild(node("span", "web-attachment__name", attachment.name));
      chip.appendChild(node("span", "web-attachment__size", formatSize(attachment.size)));
      originalList.appendChild(chip);
    }
  };
  renderOriginal();
  pane.appendChild(originalList);

  const foot = node("footer", "web-compose__foot");
  const send = node("button", "web-send", t("Send"));
  send.type = "button";
  const later = node("button", "mt-btn", t("Send later"));
  later.type = "button";
  later.setAttribute("aria-haspopup", "menu");
  const attach = node("button", "mt-btn", t("Attach"));
  attach.type = "button";
  attach.addEventListener("click", () => files.click());
  const save = node("button", "mt-btn", t("Save draft"));
  save.type = "button";
  const discard = node("button", "mt-btn", t("Discard"));
  discard.type = "button";
  const plainToggle = node("button", "mt-btn", t("Plain text"));
  plainToggle.type = "button";
  foot.append(send, later, attach, save, discard, plainToggle);
  if (state.canned.length) {
    const canned = node("select", "mt-select");
    canned.setAttribute("aria-label", t("Insert a canned response"));
    canned.appendChild(node("option", "", t("Insert canned response")));
    canned.options[0].value = "";
    state.canned.forEach((entry, index) => {
      const option = node("option", "", entry.name);
      option.value = String(index);
      canned.appendChild(option);
    });
    canned.addEventListener("change", () => {
      const entry = state.canned[Number(canned.value)];
      canned.value = "";
      if (!entry) return;
      if (plain) {
        body.setRangeText(entry.text, body.selectionStart, body.selectionEnd, "end");
        body.focus();
      } else {
        format("insertText", entry.text);
      }
    });
    foot.appendChild(canned);
  }
  const saved = node("span", "web-compose__saved");
  saved.setAttribute("aria-live", "polite");
  foot.append(node("span", "web-compose__footspacer"), saved, files);
  pane.appendChild(foot);

  const showMode = () => {
    toolbar.hidden = plain;
    editor.hidden = plain;
    body.hidden = !plain;
    plainToggle.setAttribute("aria-pressed", String(plain));
  };
  plainToggle.addEventListener("click", () => {
    plain = !plain;
    localSetting("rmail.web.compose.plain", plain ? "1" : "0");
    if (plain) {
      body.value = editorText(editor);
    } else {
      editor.textContent = "";
      editor.appendChild(textFragment(body.value));
    }
    showMode();
    (plain ? body : editor).focus();
    markDirty();
  });
  showMode();

  // The message as sent or saved; `attachments` are the files read so far.
  function message(attachments) {
    const out = {
      to: addressesOf(to.value),
      cc: addressesOf(cc.value),
      bcc: addressesOf(bcc.value),
      subject: subject.value,
      text: plain ? body.value : editorText(editor),
      from: fromSelect.value || null,
      in_reply_to: draft.inReplyTo || null,
      references: draft.references || null,
      attachments,
      // The original goes along for its formatted (HTML) version; its attachments only when ticked.
      forward: draft.forward ? { folder: draft.forward.folder, uid: draft.forward.uid, attachments: draft.forward.fromDraft || keepOriginal.checked } : null,
    };
    if (!plain) {
      // Pasted and quoted images go as Content-ID parts, not data: URLs.
      const copy = editor.cloneNode(true);
      let count = 0;
      const stamp = Date.now().toString(36);
      for (const img of copy.querySelectorAll("img")) {
        const match = /^data:(image\/(png|jpeg|gif|webp));base64,(.*)$/i.exec(img.getAttribute("src") || "");
        if (!match) continue;
        count += 1;
        const cid = `img${count}.${stamp}@rmail`;
        attachments.push({ name: `image-${count}.${match[2].toLowerCase()}`, type: match[1].toLowerCase(), data: match[3], cid });
        img.setAttribute("src", `cid:${cid}`);
      }
      // Serialises our own DOM; XHTML from older browsers is fine for the server's sanitiser.
      out.html = copy.getHTML ? copy.getHTML() : [...copy.childNodes].map((n) => new XMLSerializer().serializeToString(n)).join("");
    }
    return out;
  }

  async function payload() {
    const attachments = [];
    for (const file of attached) {
      const data = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result).split(",")[1] || "");
        reader.onerror = () => reject(new Error(t("Could not read {name}", { name: file.name })));
        reader.readAsDataURL(file);
      });
      attachments.push({ name: file.name, type: file.type || "application/octet-stream", data });
    }
    return message(attachments);
  }

  // Autosave: ~10 s after the last change, one save at a time; each save
  // replaces the previous one (the server returns the new draft's uid).
  let draftUid = mode === "draft" && original ? original.uid : null;
  let dirty = false;
  let saving = null;
  let timer = null;
  let sending = false;
  function markDirty() {
    dirty = true;
    window.clearTimeout(timer);
    timer = window.setTimeout(() => saveDraft(true), 10000);
  }
  async function saveDraft(quiet) {
    while (saving) await saving;
    if (!dirty || sending) return true;
    dirty = false;
    const included = attached.slice();
    saving = (async () => {
      try {
        const request = await payload();
        request.replace_uid = draftUid;
        const result = await api("/mail/draft", { method: "POST", body: request });
        if (result.uid) {
          draftUid = result.uid;
          // An edited draft's attachments now include the files just saved.
          if (draft.forward && draft.forward.fromDraft) {
            draft.forward.uid = result.uid;
            draft.forward.attachments.push(...included.map((file) => ({ name: file.name, size: file.size })));
            const savedFiles = new Set(included);
            for (let i = attached.length - 1; i >= 0; i--) {
              if (savedFiles.has(attached[i])) attached.splice(i, 1);
            }
            renderAttached();
            renderOriginal();
          }
        }
        saved.textContent = t("Saved {time}", { time: new Date().toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" }) });
        return true;
      } catch (error) {
        dirty = true;
        if (!quiet) toast(error.message, "error");
        return false;
      }
    })();
    const ok = await saving;
    saving = null;
    return ok;
  }
  pane.addEventListener("input", markDirty);
  pane.addEventListener("change", markDirty);
  // Closing the tab: a last save without file attachments (a page-close
  // request is limited to ~64 KB and cannot read files).
  const onPageHide = () => {
    if (!dirty || sending || attached.length || !state.token) return;
    const request = message([]);
    request.replace_uid = draftUid;
    const json = JSON.stringify(request);
    if (json.length > 60000) return;
    fetch("/api/v1/user/mail/draft", {
      method: "POST",
      keepalive: true,
      headers: { Authorization: `Bearer ${state.token}`, "Content-Type": "application/json" },
      body: json,
    }).catch(() => {});
  };
  window.addEventListener("pagehide", onPageHide);
  pane.cleanup = () => {
    window.clearTimeout(timer);
    window.removeEventListener("pagehide", onPageHide);
  };
  // Another compose window replacing this one keeps its changes.
  pane.saveNow = () => saveDraft(true);

  // Reply-all to a mailing list or to many people: ask once.
  let warned = false;
  function replyAllWarning() {
    if (warned || mode !== "reply-all" || localSetting("rmail.web.replyAllWarn") === "0") return "";
    const count = [to, cc, bcc].reduce((sum, input) => sum + addressesOf(input.value).length, 0);
    if (original && original.list) return t("You are replying to a mailing list.");
    return count > 10 ? t("You are replying to {count} people.", { count }) : "";
  }

  async function deliver(sendAt) {
    sending = true;
    send.disabled = true;
    later.disabled = true;
    window.clearTimeout(timer);
    try {
      while (saving) await saving;
      const request = await payload();
      request.draft_uid = draftUid;
      // Sent now: held 10 s by the server so Undo can still take it back.
      if (sendAt) request.send_at = Math.floor(sendAt.getTime() / 1000);
      else request.undo = true;
      const result = await api("/mail/send", { method: "POST", body: request });
      if (original && (mode === "reply" || mode === "reply-all")) {
        await api("/mail/flags", {
          method: "POST",
          body: { folder: original.folder, uids: [original.uid], add: ["\\Answered"] },
        }).catch(() => {});
      }
      if (sendAt) toast(t("Scheduled for {time}.", { time: sendAt.toLocaleString(LOCALE) }));
      else toast(t("Sent."), "", () => undoSend(result.message_id, request.bcc, request.from), 10000);
      dirty = false;
      closeCompose();
      refresh();
    } catch (error) {
      sending = false;
      toast(error.message, "error");
    } finally {
      send.disabled = false;
      later.disabled = false;
    }
  }

  function confirmThen(run) {
    const warning = replyAllWarning();
    if (!warning) return run();
    dialog(t("Reply to all?"), node("p", "", warning), t("Send anyway"), () => {
      warned = true;
      run();
    });
  }

  send.addEventListener("click", () => confirmThen(() => deliver(null)));
  later.addEventListener("click", (event) => {
    // The page's outside-click handler would close the menu at once.
    event.stopPropagation();
    sendLaterMenu(later, (date) => confirmThen(() => deliver(date)));
  });
  save.addEventListener("click", async () => {
    dirty = true;
    if (await saveDraft(false)) {
      toast(t("Draft saved."));
      closeCompose();
      refresh();
    }
  });
  // Autosaves replace drafts: an open Drafts list shows old uids.
  const refresh = () => {
    loadFolders().catch(() => {});
    if (/^drafts$/i.test(state.folder) && !state.search) openFolder(state.folder);
  };
  close.addEventListener("click", async () => {
    window.clearTimeout(timer);
    if (dirty && !(await saveDraft(false))) return;
    closeCompose();
    if (draftUid) refresh();
  });
  discard.addEventListener("click", async () => {
    window.clearTimeout(timer);
    dirty = false;
    sending = true; // no autosave after this
    while (saving) await saving;
    if (draftUid) await api("/mail/delete", { method: "POST", body: { folder: "Drafts", uids: [draftUid] } }).catch(() => {});
    closeCompose();
    if (draftUid) {
      toast(t("Draft discarded."));
      refresh();
    }
  });

  document.body.appendChild(pane);
  const start = plain ? body : editor;
  // A new message starts in To; reply, forward and drafts with recipients in the body.
  const inBody = Boolean(draft.to) || mode === "draft";
  (inBody ? start : to).focus();
  // Type above the quoted text and signature, not after them. A selection in
  // the rich editor would also move focus there, so only when it has focus.
  if (!inBody) {
    body.scrollTop = 0;
    editor.scrollTop = 0;
  } else if (plain) {
    body.setSelectionRange(0, 0);
    body.scrollTop = 0;
  } else {
    const range = document.createRange();
    range.setStart(editor, 0);
    range.collapse(true);
    window.getSelection().removeAllRanges();
    window.getSelection().addRange(range);
    editor.scrollTop = 0;
  }
}

// Undo of a send: cancel the held message (back to Drafts) and edit it again.
async function undoSend(messageId, bcc, from) {
  try {
    const list = await api("/mail/scheduled");
    const job = list.scheduled.find((j) => messageId && j.message_id === messageId);
    if (!job) throw new Error(t("Too late: the message has already been sent."));
    const done = await api("/mail/scheduled/cancel", { method: "POST", body: { id: job.id } });
    loadFolders().catch(() => {});
    toast(t("Not sent. The message is back in Drafts."));
    if (!done.uid) return;
    const data = await api(`/mail/message?folder=Drafts&uid=${done.uid}`);
    // The compose pane edits shared.current; the reader keeps its message.
    const reading = shared.current;
    shared.current = { ...data, folder: "Drafts", uid: done.uid };
    openCompose("draft", { bcc: (bcc || []).join(", "), from });
    shared.current = reading;
  } catch (error) {
    toast(error.message, "error");
  }
}

function closeCompose() {
  const pane = el("web-compose");
  if (!pane) return;
  if (pane.saveNow) pane.saveNow();
  if (pane.cleanup) pane.cleanup();
  pane.remove();
}
