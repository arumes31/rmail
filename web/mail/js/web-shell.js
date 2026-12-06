// Rmail web client: shell. An ES module; web.js loads every module, then starts them.
import { api, el, localSetting, shared, state, storage, t, toast } from "/assets/web-core.js";
import { savedImpersonation, showSignIn, signOut, startSession } from "/assets/web-signin.js";
import { loadFolders } from "/assets/web-folders.js";
import { conversations, isListed, loadMessages, visibleMessages } from "/assets/web-list.js";
import { openMessage } from "/assets/web-reader.js";
import { moveTo, selection } from "/assets/web-commands.js";
import { openCompose } from "/assets/web-compose.js";
import { when } from "/assets/web-calendar.js";
import { tdDueInline } from "/assets/web-todo.js";
// ---- notifications, shortcuts, theme -------------------------------------------


// `reload`: the open folder's message count changed (a push event).
async function pollNewMail(reload) {
  // The stream and the unread title are about the own mailbox only.
  if (!state.token || state.shared) return;
  try {
    const data = await api("/mail/folders");
    const inbox = data.folders.find((f) => f.name === "INBOX");
    const unread = inbox ? inbox.unread : 0;
    document.title = unread ? `(${unread}) ${t("Mail")} - Rmail` : `${t("Mail")} - Rmail`;
    const grew = shared.lastUnread !== null && unread > shared.lastUnread;
    if ((reload || (grew && state.folder === "INBOX")) && state.offset === 0 && !el("web-search").value) loadMessages();
    if (grew) {
      loadFolders().catch(() => {});
      if (window.Notification && Notification.permission === "granted" && document.hidden) {
        new Notification(t("New mail"), { body: unread - shared.lastUnread === 1 ? t("1 new message") : t("{count} new messages", { count: unread - shared.lastUnread }) });
      }
    }
    shared.lastUnread = unread;
  } catch (_) {
    // Next poll tries again.
  }
}

// Push: the server streams folder counts over fetch, so the token stays in
// the Authorization header (never in a URL). Polling is the fallback and
// runs whenever nothing (event or keepalive) arrived for a minute, for
// example behind a proxy that buffers the stream.
let streamSeen = 0;
export let streamAbort = null;
let streamRetry = 0;

export async function streamMail() {
  if (!state.token || streamAbort) return;
  const abort = new AbortController();
  streamAbort = abort;
  let wait = 1000; // the server ends a stream after ten minutes: reconnect soon
  try {
    const response = await fetch("/api/v1/user/mail/events", { headers: { Authorization: `Bearer ${state.token}` }, signal: abort.signal });
    if (response.status === 401) {
      signOut(false);
      return;
    }
    if (!response.ok || !response.body) throw new Error(`events: ${response.status}`);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let received = false;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      // rmail sends LF; CRLF (a rewriting proxy) is read the same.
      buffer = (buffer + decoder.decode(value, { stream: true })).replace(/\r\n/g, "\n");
      for (let end = buffer.indexOf("\n\n"); end >= 0; end = buffer.indexOf("\n\n")) {
        const data = buffer.slice(0, end).split("\n").filter((line) => line.startsWith("data:")).map((line) => line.slice(5)).join("\n");
        buffer = buffer.slice(end + 2);
        // Only a whole event or keepalive counts as alive (and holds off polling).
        received = true;
        streamSeen = Date.now();
        streamRetry = 0;
        if (data) mailChanged(JSON.parse(data).folders || []);
      }
    }
    if (!received) throw new Error("events: closed");
  } catch (_) {
    // Too many streams (429), no server support, network down: back off.
    wait = Math.min(300000, 2000 * 2 ** ++streamRetry);
  } finally {
    if (streamAbort === abort) streamAbort = null;
  }
  if (state.token && !abort.signal.aborted) window.setTimeout(streamMail, wait);
}

// Folder counts from the stream (all of them first): refresh what changed.
function mailChanged(folders) {
  if (state.shared) return;
  const known = new Map(state.folders.map((f) => [f.name, f]));
  const changed = folders.some((f) => !known.has(f.name) || known.get(f.name).total !== f.total || known.get(f.name).unread !== f.unread);
  // Against the list on screen, not the folder pane (another refresh may
  // have updated that first).
  const open = folders.find((f) => f.name === state.folder);
  const stale = Boolean(open && !state.search && open.total !== state.total);
  if (!changed && !stale) return;
  loadFolders().catch(() => {});
  pollNewMail(stale);
}

// Counts miss a change that keeps them equal (one message gone, one new in
// the same few seconds): with a live stream the open list is still reloaded
// every five minutes.
let pollTicks = 0;

// Event reminders while the page is open (no server push): the next four
// weeks are reloaded every 15 minutes, the calendar view refreshes them too.
let reminders = [];
let remindersLoaded = 0;
const reminded = new Set();

export function noteReminders(events) {
  reminders = events.filter((event) => event.reminder !== null && event.reminder !== undefined);
}

// To Do reminders (the server also mails them from todo@<domain>).
let taskReminders = [];
export function noteTaskReminders(tasks) {
  taskReminders = tasks.filter((task) => task.reminder && !task.completed);
}

async function checkReminders() {
  if (!state.token) {
    // Signed out: the next session loads its own events.
    reminders = [];
    remindersLoaded = 0;
    return;
  }
  if (Date.now() - remindersLoaded > 15 * 60000) {
    remindersLoaded = Date.now();
    const day = (offset) => new Date(Date.now() + offset * 86400000).toISOString().slice(0, 10);
    try {
      noteReminders((await api(`/calendar/events?from=${day(-1)}&to=${day(29)}`)).events);
    } catch (_) {
      // Next check tries again.
    }
    try {
      noteTaskReminders((await api("/tasks")).tasks || []);
    } catch (_) {
      // Next check tries again.
    }
  }
  const now = Date.now();
  for (const event of reminders) {
    const start = new Date(event.all_day ? `${event.start}T00:00:00` : event.start).getTime();
    const key = `${event.uid} ${event.start}`;
    // Due, and the event started at most 15 minutes ago.
    if (reminded.has(key) || Number.isNaN(start) || now < start - event.reminder * 60000 || now > start + 15 * 60000) continue;
    reminded.add(key);
    const text = `${event.summary || t("(no title)")} - ${when(event)}`;
    if (window.Notification && Notification.permission === "granted") new Notification(t("Reminder"), { body: text });
    else toast(t("Reminder: {text}", { text }));
  }
  for (const task of taskReminders) {
    const at = new Date(task.reminder).getTime();
    const key = `task ${task.uid} ${task.reminder}`;
    if (reminded.has(key) || Number.isNaN(at) || now < at || now > at + 15 * 60000) continue;
    reminded.add(key);
    const text = task.due ? t("{task} - due {date}", { task: task.summary, date: tdDueInline(task.due) }) : task.summary;
    if (window.Notification && Notification.permission === "granted") new Notification(t("To Do"), { body: text, tag: key });
    else toast(t("To Do: {text}", { text }));
  }
}

export function applyTheme() {
  const choice = localSetting("rmail.web.theme");
  const dark = choice ? choice === "dark" : window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  document.body.classList.toggle("is-dark", Boolean(dark));
}

function moveSelection(step) {
  const shown = conversations(visibleMessages());
  if (!shown.length) return;
  const index = shown.findIndex((group) => isListed(group[0], state.selected));
  const next = shown[Math.min(shown.length - 1, Math.max(0, index + step))];
  if (!next) return;
  if (next[0].folder) state.folder = next[0].folder; // an "All folders" result opens in its own folder
  openMessage(next[0].uid, next.map((m) => m.uid));
}


// ---- start ---------------------------------------------------------------



// Maintenance banner (set in the admin center; SMTP clients get 421 meanwhile),
// re-checked every minute and when the tab becomes visible again.
// Only the newest check applies; an older answer that arrives late is dropped.
let maintenanceCheck = 0;
function checkMaintenance() {
  const check = ++maintenanceCheck;
  fetch("/api/v1/maintenance", { cache: "no-store" })
    .then((response) => (response.ok ? response.json() : null))
    .then((maintenance) => {
      if (!maintenance || check !== maintenanceCheck) return;
      let banner = el("web-maintenance");
      if (!maintenance.enabled) {
        banner?.remove();
        return;
      }
      if (!banner) {
        banner = document.createElement("div");
        banner.id = "web-maintenance";
        banner.className = "web-maintenance";
        banner.setAttribute("role", "status");
        document.querySelector(".web-topbar").after(banner);
      }
      banner.textContent = maintenance.message || t("The mail server is in maintenance. Sending from mail programs may be delayed.");
    })
    .catch(() => {});
}

const saved = storage("get");

// Side effects, run once by web.js after every module has loaded.
export function boot() {
  // Older versions kept these for everyone at this browser; now per address.
  try {
    for (const key of ["rmail.contacts.groups", "rmail.todo.lists", "rmail.todo.list", "rmail.web.collapsed"]) window.localStorage.removeItem(key);
  } catch (_) {
    // Blocked storage: nothing was kept.
  }
  window.setInterval(() => {
    if (Date.now() - streamSeen > 60000) pollNewMail();
    else if (++pollTicks % 5 === 0) pollNewMail(true);
  }, 60000);
  window.setInterval(checkReminders, 30000);
  applyTheme();
  document.addEventListener("keydown", (event) => {
    if (!state.token || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.target.closest("input, textarea, select, [contenteditable]") || el("web-compose") || el("web-settings") || el("web-view")) return;
    const keys = {
      n: () => openCompose("new"),
      r: () => shared.current && openCompose("reply"),
      a: () => shared.current && openCompose("reply-all"),
      f: () => shared.current && openCompose("forward"),
      e: () => selection().length && moveTo("Archive", t("Archived.")),
      j: () => moveSelection(1),
      k: () => moveSelection(-1),
      "/": () => el("web-search").focus(),
    };
    const run = keys[event.key];
    if (run) {
      event.preventDefault();
      run();
    }
  });
  // Installable app: the worker caches only the static page and assets (sw.js).
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/web/sw.js", { scope: "/web/" }).catch(() => {});
  // The page's <title> is outside the body that i18n.js translates.
  document.title = `${t("Mail")} - Rmail`;
  // Organization name in the header (public branding endpoint).
  fetch("/api/v1/branding")
    .then((response) => (response.ok ? response.json() : null))
    .then((brand) => {
      if (brand && brand.name) {
        document.querySelector(".web-brand__name").textContent = brand.name;
        document.title = `${t("Mail")} - ${brand.name}`;
      }
    })
    .catch(() => {});
  checkMaintenance();
  window.setInterval(() => {
    if (!document.hidden) checkMaintenance();
  }, 60000);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) checkMaintenance();
  });
  // An admin's "sign in as this user": a one-time code in the fragment (never
  // sent to the server as a URL), removed before it is traded for a session.
  const impersonation = /^#impersonate=([0-9a-f]{64})$/.exec(window.location.hash);
  if (impersonation) {
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    api("/session/impersonate", { method: "POST", body: { code: impersonation[1] } })
      .then((session) => startSession(session.token, session.address, session.impersonated_by))
      .catch((error) => {
        showSignIn();
        toast(error.message, "error");
      });
  } else if (saved) {
    state.token = saved;
    api("/mail/folders")
      .then(() => startSession(saved, storage("get-address") || "", savedImpersonation()))
      .catch(() => signOut(false));
  } else {
    showSignIn();
  }
}
