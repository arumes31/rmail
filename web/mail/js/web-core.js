// Rmail web client: core. An ES module; web.js loads every module, then starts them.

// Rmail web client: mailbox sign-in, folders, message list, reading pane and
// message actions over /api/v1/user/*. The session token lives in this tab's
// sessionStorage only (cleared on sign-out or a 401).

export const el = (id) => document.getElementById(id);
// Interface language (i18n.js): English text is the key.
export const i18n = window.RmailI18n || { t: (text) => text, folderName: (name) => (name.toUpperCase() === "INBOX" ? "Inbox" : name) };
export const t = (text, vars) => i18n.t(text, vars);
// Dates in the interface language: the browser's own locale when it is in that language.
export const LOCALE = (navigator.language || "").toLowerCase().startsWith(i18n.lang || "en") ? [] : i18n.lang;
const TOKEN_KEY = "rmail.web.token";
const ADDRESS_KEY = "rmail.web.address";
export const PAGE = 50;
export const FOLDER_ICONS = {
  inbox: "Inbox",
  sent: "Send",
  drafts: "Edit",
  trash: "Delete",
  junk: "Blocked",
  archive: "Archive",
};
// Label and folder colours, and folder icons: the same lists the server accepts.
export const STYLE_COLORS = [
  ["#d13438", "Red"], ["#ca5010", "Orange"], ["#c19c00", "Yellow"], ["#498205", "Green"],
  ["#038387", "Teal"], ["#0078d4", "Blue"], ["#8764b8", "Purple"], ["#69797e", "Grey"],
];
export const FOLDER_STYLE_ICONS = [
  ["Folder", "Folder"], ["FavoriteStar", "Star"], ["Work", "Work"], ["Home", "Home"],
  ["People", "People"], ["Airplane", "Travel"], ["Calendar", "Calendar"], ["Tag", "Tag"],
  ["Lock", "Lock"], ["Bookmarks", "Bookmarks"], ["Mail", "Mail"], ["Archive", "Archive folder"],
];
// Pinned mail is the IMAP keyword $Pinned; labels are keywords without "$".
export const PINNED = "$Pinned";
export const COLLAPSED_KEY = "rmail.web.collapsed";
export const state = {
  token: null,
  address: "",
  // The admin of an admin "sign in as" session (red banner), else null.
  impersonatedBy: null,
  // A shared mailbox on screen (read-only), or null for the own one.
  shared: null,
  // Bumped on every mailbox switch; answers to older mail calls are dropped.
  mailboxGen: 0,
  folders: [],
  folder: "INBOX",
  messages: [],
  total: 0,
  offset: 0,
  selected: null,
  // All messages of the open conversation (delete/move act on them).
  selectedUids: [],
  // Ticked conversations for bulk actions: first uid -> all its uids.
  checked: new Map(),
  // Where a Shift+click range starts, and the conversations as listed.
  anchor: null,
  rowGroups: [],
  // A server search on screen ({q, all, terms}), and the folder it started from.
  search: null,
  searchHome: "INBOX",
  // Quick filter of the listed mail: all, unread, flagged, attachments, contacts.
  filter: "all",
  // Lowercased addresses of the contacts (the "From contacts" filter), loaded once.
  contactAddresses: null,
  threads: localSetting("rmail.web.threads") === "1",
  allFolders: false,
  canned: [],
  // From the preferences: label name -> colour, folder -> { color, icon, favorite, order, count }.
  labelColors: {},
  folderStyles: {},
  // Folder -> { archive, archive_days, retention, retention_days }, applied by the server.
  folderPolicies: {},
};

// Per-browser conveniences; the page works without storage.
export function localSetting(key, value) {
  try {
    if (value !== undefined) window.localStorage.setItem(key, value);
    return window.localStorage.getItem(key);
  } catch (_) {
    return null;
  }
}

// A setting that holds the user's own words (group, list and folder names):
// kept per address, so the next person at this browser never sees them.
// Until the address is known (a session restored before it was saved) a
// write waits here and is stored once it is ([`flushUserSettings`]).
const pendingUserSettings = new Map();
export function userSetting(key, value) {
  if (!state.address) {
    if (value !== undefined) pendingUserSettings.set(key, value);
    return pendingUserSettings.has(key) ? pendingUserSettings.get(key) : null;
  }
  return localSetting(`${key}:${state.address.toLowerCase()}`, value);
}

// Older versions kept these for everyone at this browser; now per address.
const SHARED_USER_SETTINGS = ["rmail.contacts.groups", "rmail.todo.lists", "rmail.todo.list", COLLAPSED_KEY];

// The address is known now: adopt what an older version kept for this
// browser (without overwriting the address's own), then store what waited.
export function flushUserSettings() {
  if (!state.address) return;
  for (const key of SHARED_USER_SETTINGS) {
    const old = localSetting(key);
    if (old === null) continue;
    // A failed write (quota) keeps the old copy for the next sign-in.
    if (userSetting(key) === null && userSetting(key, old) !== old) continue;
    try {
      window.localStorage.removeItem(key);
    } catch (_) {
      // Blocked storage: nothing was kept.
    }
  }
  for (const [key, value] of pendingUserSettings) userSetting(key, value);
  pendingUserSettings.clear();
}

// The session token and its address, in this tab's sessionStorage.
export function storage(action, value) {
  try {
    if (action === "get") return window.sessionStorage.getItem(TOKEN_KEY);
    if (action === "set") window.sessionStorage.setItem(TOKEN_KEY, value);
    if (action === "get-address") return window.sessionStorage.getItem(ADDRESS_KEY);
    if (action === "set-address") window.sessionStorage.setItem(ADDRESS_KEY, value);
    if (action === "clear") {
      window.sessionStorage.removeItem(TOKEN_KEY);
      window.sessionStorage.removeItem(ADDRESS_KEY);
    }
  } catch (_) {
    // Private mode or blocked storage: the session lasts for this page only.
  }
  return null;
}

export function icon(name) {
  const span = document.createElement("span");
  span.className = `icon icon--${name}`;
  span.setAttribute("aria-hidden", "true");
  return span;
}

export function node(tag, className, text) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (text !== undefined) item.textContent = text;
  return item;
}

// `undo` adds an Undo button and keeps the toast for 8 seconds (or `ms`).
export function toast(message, kind, undo, ms) {
  const item = node("div", kind === "error" ? "mt-toast mt-toast--error" : "mt-toast");
  item.appendChild(icon(kind === "error" ? "Error" : "Info"));
  item.appendChild(node("span", "", message));
  if (undo) {
    const button = node("button", "mt-btn mt-btn--link mt-toast__undo", t("Undo"));
    button.type = "button";
    button.addEventListener("click", () => {
      item.remove();
      undo();
    });
    item.appendChild(button);
  }
  el("web-toast-host").appendChild(item);
  window.setTimeout(() => item.remove(), ms || (undo ? 8000 : 4200));
}

// Own-account routes that never carry a shared mailbox's folder or uid.
const OWN_ROUTES = ["/mail/prefs", "/mail/identities", "/mail/settings", "/mail/shared"];

export async function api(path, options) {
  const opts = options || {};
  const headers = {};
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  // In a shared mailbox every mail call names it, so the server reads it or
  // refuses (writes, sending) instead of acting on the own mailbox.
  const scoped = path.startsWith("/mail/") && !OWN_ROUTES.includes(path.split("?")[0]);
  if (state.shared && scoped) headers["X-Rmail-Mailbox"] = state.shared;
  // An answer about the mailbox shown before a switch never completes, so
  // no caller renders or acts on another mailbox's folders or uids.
  const generation = state.mailboxGen;
  const stale = () => scoped && generation !== state.mailboxGen;
  if (opts.body) headers["Content-Type"] = "application/json";
  const response = await fetch(`/api/v1/user${path}`, {
    method: opts.method || "GET",
    headers,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
    signal: opts.signal,
  });
  if (response.status === 401 && state.token) {
    hooks.signOut(false);
    throw new Error(t("Your session has ended. Sign in again."));
  }
  if (stale()) return new Promise(() => {});
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    if (stale()) return new Promise(() => {});
    throw new Error(data.error || t("Request failed ({status})", { status: response.status }));
  }
  if (opts.raw) return response;
  const data = response.status === 204 ? null : await response.json();
  if (stale()) return new Promise(() => {});
  return data;
}

// Search form of text, as the server's search folds it (webmail/list.rs
// `fold`): lowercase, accents and other marks removed, ß→ss and the like.
const FOLD_LETTERS = { "ß": "ss", "æ": "ae", "œ": "oe", "þ": "th", "ø": "o", "ł": "l", "đ": "d", "ı": "i", "ς": "σ" };
export function fold(text) {
  return text.normalize("NFKD").toLowerCase().replace(/\p{M}/gu, "").replace(/[ßæœþøłđıς]/g, (c) => FOLD_LETTERS[c]);
}

// Values other modules assign as well (imported bindings are read-only).
export const shared = {
  otherLoad: 0,
  current: null, // the message open in the reading pane
  knownSenders: null,
  recentRecipients: null,
  contactsCache: [],
  lastUnread: null,
};

// Functions of later modules this one calls back into (set by their boot()).
export const hooks = {};

// Every aria-modal dialog: Tab stays inside the topmost one, and focus goes
// back to the control that opened it when it closes (WCAG 2.4.3).
const modalOpeners = new WeakMap();
// Open dialogs, oldest first: the last one is on top, whatever the document order.
let modalStack = [];
// Observer callbacks run after the dialog may have taken focus: remember the
// last focus outside any dialog and inside each one instead of reading activeElement late.
let focusOutsideModal = null;
const focusInModal = new WeakMap();
document.addEventListener("focusin", (event) => {
  const modal = event.target.closest?.("[aria-modal='true']");
  if (modal) focusInModal.set(modal, event.target);
  else focusOutsideModal = event.target;
});
const openModals = () => modalStack.filter((modal) => modal.isConnected && modal.getClientRects().length);
new MutationObserver((records) => {
  for (const record of records) {
    for (const added of record.addedNodes) {
      if (!(added instanceof Element)) continue;
      const modal = added.matches("[aria-modal='true']") ? added : added.querySelector("[aria-modal='true']");
      if (!modal || modalStack.includes(modal)) continue;
      // Opened from inside another dialog: its opener is the control last focused there.
      const parent = openModals().pop();
      modalOpeners.set(modal, parent ? focusInModal.get(parent) : focusOutsideModal);
      modalStack.push(modal);
    }
  }
  // Additions first: a dialog that replaces another in one step is already on
  // the stack when the old one goes, so focus is not pulled out from under it.
  for (const record of records) {
    for (const removed of record.removedNodes) {
      if (!(removed instanceof Element)) continue;
      const modal = removed.matches("[aria-modal='true']") ? removed : removed.querySelector("[aria-modal='true']");
      if (!modal || modal.isConnected) continue;
      modalStack = modalStack.filter((open) => open !== modal);
      let opener = modalOpeners.get(modal);
      // Its opener's dialog closed meanwhile: go back to what opened that one.
      while (opener && !opener.isConnected) opener = modalOpeners.get(opener.closest("[aria-modal='true']"));
      const top = openModals().pop();
      if (opener?.isConnected && (!top || top.contains(opener))) opener.focus();
    }
  }
}).observe(document.body, { childList: true, subtree: true });
document.addEventListener("keydown", (event) => {
  if (event.key !== "Tab") return;
  const modal = openModals().pop();
  if (!modal) return;
  const items = [...modal.querySelectorAll("button, input, select, textarea, a[href], [tabindex]:not([tabindex='-1'])")].filter((item) => !item.disabled && item.getClientRects().length);
  if (!items.length) return;
  const first = items[0];
  const last = items[items.length - 1];
  if (!modal.contains(document.activeElement)) {
    event.preventDefault();
    first.focus();
  } else if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
});
