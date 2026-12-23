// Rmail web client: commands. An ES module; web.js loads every module, then starts them.
import { LOCALE, PINNED, api, el, fold, icon, localSetting, node, shared, state, t, toast } from "/assets/web-core.js";
import { signOut } from "/assets/web-signin.js";
import { findFolder, folderIcon, folderLabel, loadFolders } from "/assets/web-folders.js";
import { clearChecked, hasKeyword, isListed, labelChips, labelChoices, loadMessages, openFolder, quickFilterMenu, renderList, showChecked } from "/assets/web-list.js";
import { blockSender, clearReading, createTaskFrom, downloadEml, viewSource } from "/assets/web-reader.js";
import { attachSuggestions, morningIn, nextMonday, openCompose, timeMenu } from "/assets/web-compose.js";
import { openSettings } from "/assets/web-settings.js";
import { folderMenu, newFolder } from "/assets/web-folderadmin.js";
import { calDay, calOpt, calState, loadContacts, openCalendar } from "/assets/web-calendar.js";
import { openTasks, tdState } from "/assets/web-todo.js";
import { ctName, ctState, openPeople } from "/assets/web-contacts.js";
// ---- commands ------------------------------------------------------------

const MESSAGE_COMMANDS = ["delete", "archive", "more-actions", "reply", "reply-all", "forward"];

export function setCommandsEnabled(enabled) {
  // With ticked rows the bar shows bulk commands; reply and forward need one message.
  const bulk = state.checked.size > 0;
  document.querySelector(".web-commandbar").classList.toggle("is-bulk", bulk);
  el("web-bulk-count").textContent = bulk ? t("{count} selected", { count: state.checked.size }) : "";
  for (const action of MESSAGE_COMMANDS) {
    const button = document.querySelector(`.web-commandbar [data-action="${action}"]`);
    if (button) button.disabled = bulk ? ["reply", "reply-all", "forward"].includes(action) : !enabled;
  }
}

// A move or a delete into Trash answers with the uids in the target: Undo
// moves them back (an expunge in Trash answers without, so no Undo).
export async function act(path, body, done, undoable = true) {
  try {
    const result = await api(path, { method: "POST", body });
    const back = undoable && result && result.to && result.uids && result.uids.length
      ? () => act("/mail/move", { folder: result.to, uids: result.uids, to: body.folder }, t("Undone."), false)
      : null;
    if (done) toast(done, null, back);
    state.selected = null;
    state.selectedUids = [];
    state.checked.clear();
    clearReading();
    await Promise.all([state.search ? runSearch() : loadMessages(), loadFolders()]);
  } catch (error) {
    toast(error.message, "error");
  }
}

export function selection() {
  if (state.checked.size) return [...state.checked.values()].flat();
  if (state.selected === null) return [];
  return state.selectedUids.length ? state.selectedUids : [state.selected];
}

async function copyInto(to, uids = selection()) {
  try {
    await api("/mail/copy", { method: "POST", body: { folder: state.folder, uids, to } });
    toast(t("Copied to {folder}.", { folder: folderLabel(to) }));
    loadFolders().catch(() => {});
    return true;
  } catch (error) {
    toast(error.message, "error");
    return false;
  }
}

// Every other folder as menu entries, with a filter box once there are many.
function folderChoices(run) {
  const folders = state.folders.filter((f) => f.name !== state.folder);
  const parts = [];
  const list = node("div", "web-submenu__list");
  list.setAttribute("role", "none"); // a scroll box only: the choices belong to the menu
  const buttons = folders.map((folder) => {
    const choice = node("button", "mt-flyout__item", folderLabel(folder.name));
    choice.type = "button";
    choice.setAttribute("role", "menuitem");
    choice.dataset.name = folderLabel(folder.name).toLowerCase();
    choice.prepend(folderIcon(folder.name));
    choice.addEventListener("click", () => {
      closeMenus();
      run(folder.name);
    });
    list.appendChild(choice);
    return choice;
  });
  if (folders.length > 8) {
    const filter = node("input", "mt-input web-submenu__filter");
    filter.type = "search";
    filter.placeholder = t("Find a folder");
    filter.setAttribute("aria-label", t("Find a folder"));
    filter.addEventListener("input", () => {
      const query = filter.value.trim().toLowerCase();
      for (const choice of buttons) choice.hidden = Boolean(query) && !choice.dataset.name.includes(query);
    });
    // Enter takes the first folder still shown.
    filter.addEventListener("keydown", (event) => {
      if (event.key === "Enter") buttons.find((b) => !b.hidden)?.click();
    });
    parts.push(filter);
  }
  if (!folders.length) list.appendChild(node("div", "mt-flyout__item", t("No other folders")));
  parts.push(list);
  return parts;
}

// "Move to folder ›" / "Copy to folder ›": a side menu with every folder
// (a filter box once there are many), instead of one menu line per folder.
function folderSubmenu(menu, label, run, choices = folderChoices) {
  const item = node("button", "mt-flyout__item web-submenu__item", label);
  item.type = "button";
  item.setAttribute("aria-haspopup", "menu");
  item.setAttribute("aria-expanded", "false");
  item.appendChild(icon("ChevronRightSmall"));
  const open = () => {
    if (item.getAttribute("aria-expanded") === "true") return;
    menu.querySelector(".web-submenu")?.remove();
    menu.querySelectorAll(".web-submenu__item").forEach((other) => other.setAttribute("aria-expanded", "false"));
    item.setAttribute("aria-expanded", "true");
    const sub = node("div", "mt-flyout mt-flyout--context web-submenu");
    sub.setAttribute("role", "menu");
    sub.append(...choices(run));
    // ArrowLeft (outside the filter box) closes the side menu, back to its entry.
    sub.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowLeft" || event.target.matches("input")) return;
      sub.remove();
      item.setAttribute("aria-expanded", "false");
      item.focus();
    });
    menu.appendChild(sub);
    // Beside the entry; to the left or higher up when it would leave the window.
    const menuBox = menu.getBoundingClientRect();
    const itemBox = item.getBoundingClientRect();
    sub.style.top = `${itemBox.top - menuBox.top - 6}px`;
    const subBox = sub.getBoundingClientRect();
    if (subBox.right > window.innerWidth - 8) sub.classList.add("is-left");
    const below = subBox.bottom - (window.innerHeight - 8);
    if (below > 0) sub.style.top = `${Math.max(-menuBox.top + 8, parseFloat(sub.style.top) - below)}px`;
    sub.querySelector("input, button")?.focus({ preventScroll: true });
  };
  item.addEventListener("mouseenter", open);
  item.addEventListener("click", open);
  item.addEventListener("keydown", (event) => {
    if (event.key === "ArrowRight") open();
  });
  return item;
}

// The toolbar's "Move to": the folder list as a menu under the button.
function moveToFolder(anchor) {
  const open = el("web-more-menu");
  closeMenus();
  if (open && open.dataset.owner === "move-to") return; // second click closes it
  const menu = node("div", "mt-flyout mt-flyout--context web-folder-menu");
  menu.id = "web-more-menu";
  menu.dataset.owner = "move-to";
  menu.setAttribute("role", "menu");
  menu.append(...folderChoices((to) => moveTo(to, t("Moved to {folder}.", { folder: folderLabel(to) }))));
  // Esc closes it (the page's handler); keep focus on the button, not the page.
  menu.addEventListener("keydown", (event) => {
    if (event.key === "Escape") anchor.focus();
  });
  placeMenu(menu, anchor, null, 240);
  menu.querySelector("input, button")?.focus({ preventScroll: true });
}

export function moveTo(target, done, uids = selection(), folder = state.folder) {
  if (!findFolder(target)) {
    toast(t("There is no {folder} folder.", { folder: folderLabel(target) }), "error");
    return;
  }
  act("/mail/move", { folder, uids, to: findFolder(target).name }, done);
}

// `target`: the folder and messages, taken when the command is given, so a
// selection that changes while the request runs is not touched.
export async function setFlag(flag, on, target = { folder: state.folder, uids: selection() }) {
  const { folder, uids } = target;
  try {
    await api("/mail/flags", {
      method: "POST",
      body: { folder, uids, add: on ? [flag] : [], remove: on ? [] : [flag] },
    });
    const keyword = !flag.startsWith("\\");
    const changed = new Set(uids);
    const ours = (m) => changed.has(m.uid) && (m.folder || state.folder) === folder;
    if (state.search) {
      // Keep the results on screen: update the rows in place.
      const key = flag === "\\Seen" ? "seen" : "flagged";
      for (const m of state.messages.filter(ours)) {
        if (!keyword) m[key] = on;
        else m.keywords = (m.keywords || []).filter((k) => k.toLowerCase() !== flag.toLowerCase()).concat(on ? [flag] : []);
      }
      renderList();
      await loadFolders();
    } else {
      // Pinning reorders the folder: reload from its first page.
      if (keyword && state.folder === folder) state.offset = 0;
      await Promise.all([loadMessages(), loadFolders()]);
    }
    // Each changed message open in the reading pane (a conversation shows several)
    // updates its own labels: it may not be on the page just reloaded.
    if (!keyword) return;
    for (const labels of document.querySelectorAll(".web-reading__labels")) {
      if (labels.dataset.folder !== folder || !changed.has(Number(labels.dataset.uid))) continue;
      labels.keywords = labels.keywords.filter((k) => k.toLowerCase() !== flag.toLowerCase()).concat(on ? [flag] : []);
      labels.replaceChildren(...labelChips(labels.keywords));
    }
  } catch (error) {
    toast(error.message, "error");
  }
}

export function closeMenus() {
  const launcher = el("web-launcher");
  const toggle = document.querySelector("[data-action='app-launcher']");
  // Focus inside the closing launcher would be lost: hand it back to the toggle.
  if (launcher.contains(document.activeElement)) toggle?.focus();
  launcher.hidden = true;
  toggle?.setAttribute("aria-expanded", "false");
  const menu = el("web-more-menu");
  if (menu) menu.remove();
}

// A menu opened from a button (anchor) or by right-click (at = {x, y}).
export function placeMenu(menu, anchor, at, width) {
  menu.style.position = "fixed";
  if (at) {
    menu.style.top = `${Math.min(at.y, window.innerHeight - 40)}px`;
    menu.style.left = `${Math.max(8, Math.min(at.x, window.innerWidth - width - 8))}px`;
  } else {
    const rect = anchor.getBoundingClientRect();
    menu.style.top = `${rect.bottom + 4}px`;
    menu.style.left = `${Math.max(8, rect.right - width)}px`;
  }
  document.body.appendChild(menu);
  // Keep a long menu (many "Move to" entries) on screen.
  const overflow = menu.getBoundingClientRect().bottom - window.innerHeight + 8;
  if (overflow > 0) menu.style.top = `${Math.max(8, parseFloat(menu.style.top) - overflow)}px`;
}

// The account button opens a menu; signing out is one of its entries.
function accountMenu(anchor) {
  const open = el("web-more-menu");
  closeMenus();
  if (open && open.dataset.owner === "account") return; // second click closes it
  const menu = node("div", "mt-flyout mt-flyout--context");
  menu.id = "web-more-menu";
  menu.dataset.owner = "account";
  const name = el("web-me-name").textContent;
  menu.appendChild(node("div", "mt-flyout__item web-account__who", name));
  if (state.address && state.address !== name) {
    menu.appendChild(node("div", "mt-flyout__item web-account__address", state.address));
  }
  for (const [label, run] of [[t("Settings"), () => openSettings()], [t("Sign out"), () => signOut(true)]]) {
    const item = node("button", "mt-flyout__item", label);
    item.type = "button";
    item.addEventListener("click", () => {
      closeMenus();
      run();
    });
    menu.appendChild(item);
  }
  placeMenu(menu, anchor, null, 240);
}

export function moreMenu(anchor, at) {
  closeMenus();
  const bulk = state.checked.size > 0;
  const message = bulk ? null : state.messages.find((m) => isListed(m, state.selected));
  if (!bulk && !message) return;
  const menu = node("div", "mt-flyout mt-flyout--context");
  menu.id = "web-more-menu";
  const entries = [];
  if (at && bulk) entries.push([t("Delete"), () => act("/mail/delete", { folder: state.folder, uids: selection() }, t("Deleted."))]);
  if (at && !bulk) {
    entries.push(
      [t("Reply"), () => openCompose("reply")],
      [t("Reply all"), () => openCompose("reply-all")],
      [t("Forward"), () => openCompose("forward")],
      [t("Delete"), () => act("/mail/delete", { folder: state.folder, uids: selection() }, t("Deleted."))],
    );
  }
  if (bulk) {
    entries.push(
      [t("Mark as read"), () => setFlag("\\Seen", true)],
      [t("Mark as unread"), () => setFlag("\\Seen", false)],
      [t("Flag"), () => setFlag("\\Flagged", true)],
      [t("Clear flag"), () => setFlag("\\Flagged", false)],
      [t("Pin"), () => setFlag(PINNED, true)],
      [t("Unpin"), () => setFlag(PINNED, false)],
    );
  } else {
    const pinned = hasKeyword(message, PINNED);
    entries.push(
      [t(message.seen ? "Mark as unread" : "Mark as read"), () => setFlag("\\Seen", !message.seen)],
      [t(message.flagged ? "Clear flag" : "Flag"), () => setFlag("\\Flagged", !message.flagged)],
      [t(pinned ? "Unpin" : "Pin"), () => setFlag(PINNED, !pinned)],
    );
  }
  entries.push(
    [t(state.folder.toLowerCase() === "junk" ? "Not junk" : "Move to Junk"), () =>
      state.folder.toLowerCase() === "junk" ? moveTo("INBOX", t("Moved to Inbox.")) : moveTo("Junk", t("Moved to Junk."))],
  );
  // The server parses From (quoted names, comments); a regex here could pick a decoy address.
  const parsed = !bulk && shared.current && shared.current.uid === message.uid ? shared.current.from_address || "" : "";
  const sender = parsed.includes("@") ? parsed : "";
  // A shared mailbox is read-only: no rules, blocks or tasks built from it.
  if (sender && !state.shared) {
    entries.push([t("Create rule…"), () => openSettings({ conditions: [{ field: "from", contains: sender }], action: "move" })]);
    if (sender.toLowerCase() !== state.address.toLowerCase()) entries.push([t("Block sender"), () => blockSender(sender, message.uid)]);
  }
  if (!bulk && !state.shared) entries.push([t("Create task…"), () => createTaskFrom(message)]);
  // Snooze only in the own mailbox; the menu needs the anchor of this one.
  if (!state.shared && state.folder === "Snoozed") {
    entries.push([t("Unsnooze"), () => act("/mail/unsnooze", { folder: state.folder, uids: selection() }, t("Moved to Inbox."), false)]);
  } else if (!state.shared) {
    entries.push([t("Snooze…"), () => snoozeMenu(anchor, at)]);
  }
  // The message open in the reading pane (a right-clicked row is opened first).
  const open = !bulk && shared.current && shared.current.uid === message.uid ? shared.current : null;
  if (open) {
    entries.push(
      [t("Print"), () => window.print()],
      [t("View source"), () => viewSource(open)],
      [t("Download (.eml)"), () => downloadEml(open)],
    );
  }
  for (const [label, run] of entries) {
    const item = node("button", "mt-flyout__item", label);
    item.type = "button";
    item.addEventListener("click", () => {
      closeMenus();
      run();
    });
    // Hovering a plain entry closes an open folder submenu.
    item.addEventListener("mouseenter", () => {
      menu.querySelector(".web-submenu")?.remove();
      menu.querySelectorAll(".web-submenu__item").forEach((other) => other.setAttribute("aria-expanded", "false"));
    });
    menu.appendChild(item);
  }
  menu.appendChild(node("div", "mt-flyout__sep"));
  menu.appendChild(folderSubmenu(menu, t("Label"), null, labelChoices));
  menu.appendChild(folderSubmenu(menu, t("Move to folder"), (to) => moveTo(to, t("Moved to {folder}.", { folder: folderLabel(to) }))));
  menu.appendChild(folderSubmenu(menu, t("Copy to folder"), (to) => copyInto(to)));
  placeMenu(menu, anchor, at, 220);
}


// Snooze: to the Snoozed folder until a picked time, then back in the Inbox, unread.
function snoozeMenu(anchor, at) {
  const uids = selection();
  const folder = state.folder;
  const entries = [
    [t("Later today"), new Date(Date.now() + 3 * 3600000)],
    [t("Tomorrow 8:00"), morningIn(1)],
    [t("Next week"), nextMonday()],
  ];
  timeMenu(anchor, entries, { title: t("Snooze until"), action: t("Snooze"), days: 366 }, (date) => {
    const until = Math.floor(date.getTime() / 1000);
    act("/mail/snooze", { folder, uids, until }, t("Snoozed until {time}.", { time: date.toLocaleString(LOCALE) }), false);
  }, at);
}

// Where Enter searches, picked from a menu like the others on the page.
// "All folders" leaves Trash and Junk out; the third scope takes them in.
const SEARCH_SCOPES = [["folder", t("This folder")], ["all", t("All folders")], ["trash", t("All folders with Trash and Junk")]];
function scopeMenu(anchor) {
  const open = el("web-more-menu");
  closeMenus();
  if (open && open.dataset.owner === "scope") return; // second click closes it
  const menu = node("div", "mt-flyout mt-flyout--context web-scope-menu");
  menu.id = "web-more-menu";
  menu.dataset.owner = "scope";
  menu.setAttribute("role", "menu");
  for (const [scope, label] of SEARCH_SCOPES) {
    const current = anchor.dataset.scope === scope;
    const item = node("button", "mt-flyout__item", label);
    item.type = "button";
    item.setAttribute("role", "menuitemradio");
    item.setAttribute("aria-checked", String(current));
    item.prepend(current ? icon("CheckMark") : node("span", "icon"));
    item.addEventListener("click", () => {
      closeMenus();
      anchor.dataset.scope = scope;
      el("web-search-scope-label").textContent = label;
      if (el("web-search").value.trim()) runSearch();
      el("web-search").focus();
    });
    menu.appendChild(item);
  }
  anchor.setAttribute("aria-expanded", "true");
  const observer = new MutationObserver(() => {
    if (!menu.isConnected) {
      anchor.setAttribute("aria-expanded", "false");
      observer.disconnect();
    }
  });
  observer.observe(document.body, { childList: true });
  // Esc closes it (the page's handler); keep focus on the scope button, not the page.
  menu.addEventListener("keydown", (event) => {
    if (event.key === "Escape") anchor.focus();
  });
  placeMenu(menu, anchor, null, 160);
  menu.querySelector('[aria-checked="true"]').focus();
}

// The search on its way: a new one cancels it (the server stops it too).
let searchAbort = null;
export function abortSearch() {
  searchAbort?.abort();
  searchAbort = null;
}
async function runSearch() {
  const q = el("web-search").value.trim();
  if (!q) return;
  const scope = el("web-search-scope").dataset.scope;
  const all = scope !== "folder";
  if (!state.search) state.searchHome = state.folder;
  // Back to the folder the search started in (an all-folder result may have moved it).
  if (!all) state.folder = state.searchHome;
  searchAbort?.abort();
  const abort = new AbortController();
  searchAbort = abort;
  try {
    const where = all ? `all=true${scope === "trash" ? "&trash=true" : ""}` : `folder=${encodeURIComponent(state.folder)}`;
    const data = await api(`/mail/search?${where}&q=${encodeURIComponent(q)}`, { signal: abort.signal });
    if (abort.signal.aborted) return;
    // in:<folder> searched that one folder: its hits carry its UIDs.
    const one = data.folder != null;
    if (one) state.folder = data.folder;
    state.search = { q, all: !one, where, terms: data.terms || [], next: data.next };
    state.messages = data.messages;
    state.total = data.total;
    state.offset = 0;
    state.selected = null;
    state.selectedUids = [];
    state.checked.clear();
    clearReading();
    el("web-messages").classList.toggle("is-search-all", !one);
    el("web-folder-title").textContent = one ? folderLabel(state.folder) : t("All folders");
    renderList();
    searchCount();
    if (!state.shared) otherResults(state.search.terms);
  } catch (error) {
    if (!abort.signal.aborted) toast(error.message, "error");
  } finally {
    if (searchAbort === abort) searchAbort = null;
  }
}

function searchCount() {
  const { all, next } = state.search;
  const text = next ? (all ? "{count} found in all folders so far" : "{count} found so far") : all ? "{count} found in all folders" : "{count} found";
  el("web-folder-count").textContent = t(text, { count: state.messages.length });
}

// The next page of the search on screen: older mail after the last hit.
// False when none can start now (nothing more, or a search is running).
export function searchMore() {
  if (!state.search?.next || searchAbort) return false;
  loadMoreResults(state.search);
  return true;
}

async function loadMoreResults(search) {
  const abort = new AbortController();
  searchAbort = abort;
  try {
    const data = await api(`/mail/search?${search.where}&q=${encodeURIComponent(search.q)}&cursor=${encodeURIComponent(search.next)}`, { signal: abort.signal });
    if (abort.signal.aborted || state.search !== search) return;
    search.next = data.next;
    state.messages = state.messages.concat(data.messages);
    state.total = state.messages.length;
    renderList();
    searchCount();
  } catch (error) {
    if (abort.signal.aborted) return;
    toast(error.message, "error");
    renderList(); // the button again
  } finally {
    if (searchAbort === abort) searchAbort = null;
  }
}

// The advanced search panel: builds the operator query, puts it in the box and runs it.
function advancedSearch(anchor) {
  const open = el("web-more-menu");
  closeMenus();
  if (open && open.dataset.owner === "advanced") return; // second click closes it
  const form = node("form", "mt-flyout mt-flyout--context web-advsearch");
  form.id = "web-more-menu";
  form.dataset.owner = "advanced";
  form.setAttribute("role", "dialog");
  form.setAttribute("aria-label", t("Advanced search"));
  const field = (label, type) => {
    const input = node("input", type === "checkbox" ? "" : "mt-input");
    input.type = type;
    const row = node("label", type === "checkbox" ? "web-advsearch__check" : "web-advsearch__row");
    if (type === "checkbox") row.append(input, node("span", "", label));
    else row.append(node("span", "", label), input);
    form.appendChild(row);
    return input;
  };
  const from = field(t("From"), "text");
  const to = field(t("To"), "text");
  const cc = field(t("Cc"), "text");
  const subject = field(t("Subject"), "text");
  const words = field(t("Has words"), "text");
  const after = field(t("Date from"), "date");
  const before = field(t("Date to"), "date");
  const larger = field(t("Larger than (e.g. 5M)"), "text");
  const smaller = field(t("Smaller than (e.g. 200K)"), "text");
  const folder = node("select", "mt-input");
  folder.appendChild(Object.assign(node("option", "", t("Any (see Search in)")), { value: "" }));
  for (const f of state.folders || []) folder.appendChild(Object.assign(node("option", "", folderLabel(f.name)), { value: f.name }));
  const folderRow = node("label", "web-advsearch__row");
  folderRow.append(node("span", "", t("In folder")), folder);
  form.appendChild(folderRow);
  const attachment = field(t("Has attachment"), "checkbox");
  const unread = field(t("Unread only"), "checkbox");
  const flagged = field(t("Flagged only"), "checkbox");
  const scope = node("select", "mt-input");
  for (const [value, label] of SEARCH_SCOPES) scope.appendChild(Object.assign(node("option", "", label), { value }));
  scope.value = el("web-search-scope").dataset.scope;
  const scopeRow = node("label", "web-advsearch__row");
  scopeRow.append(node("span", "", t("Search in:")), scope);
  form.appendChild(scopeRow);
  form.appendChild(node("p", "web-advsearch__hint", t("Or type operators in the box; the ? button lists them. Words match from their start, ignoring case and accents. Text attachments are searched too, PDFs are not.")));
  const go = node("button", "mt-btn mt-btn--primary", t("Search"));
  go.type = "submit";
  form.appendChild(go);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const quote = (value) => (/\s/.test(value) ? `"${value.replace(/"/g, "")}"` : value.replace(/"/g, ""));
    const parts = [];
    for (const [key, input] of [["from", from], ["to", to], ["cc", cc], ["subject", subject], ["larger", larger], ["smaller", smaller], ["in", folder]]) {
      if (input.value.trim()) parts.push(`${key}:${quote(input.value.trim())}`);
    }
    if (words.value.trim()) parts.push(words.value.trim());
    if (after.value) parts.push(`after:${after.value}`);
    // "Date to" includes that day; before: does not.
    if (before.value) parts.push(`before:${new Date(Date.parse(`${before.value}T00:00:00Z`) + 86400000).toISOString().slice(0, 10)}`);
    if (attachment.checked) parts.push("has:attachment");
    if (unread.checked) parts.push("is:unread");
    if (flagged.checked) parts.push("is:flagged");
    if (!parts.length) return;
    closeMenus();
    const box = el("web-search-scope");
    box.dataset.scope = scope.value;
    el("web-search-scope-label").textContent = SEARCH_SCOPES.find(([value]) => value === scope.value)[1];
    el("web-search").value = parts.join(" ");
    el("web-search-clear").hidden = false;
    runSearch();
  });
  anchor.setAttribute("aria-expanded", "true");
  const observer = new MutationObserver(() => {
    if (!form.isConnected) {
      anchor.setAttribute("aria-expanded", "false");
      observer.disconnect();
    }
  });
  observer.observe(document.body, { childList: true });
  placeMenu(form, anchor.closest(".web-search"), null, 340);
  from.focus();
}

// The search syntax, opened by the ? next to the box.
const SEARCH_HELP = [
  ["from:anna", "Sender"],
  ["to:bob", "To or Cc"],
  ["cc:bob", "To or Cc (like to:)"],
  ["subject:\"weekly report\"", "Subject"],
  ["body:invoice", "Message text only"],
  ["has:attachment", "With attachments"],
  ["is:unread", "Unread only"],
  ["is:flagged", "Flagged only"],
  ["after:2026-01-01", "Arrived on or after that day (YYYY-MM-DD)"],
  ["before:2026-02-01", "Arrived before that day"],
  ["larger:5M", "Larger than (K, M or G)"],
  ["smaller:200K", "Smaller than (K, M or G)"],
  ["in:Sent", "Search that folder instead"],
  ["\"exact phrase\"", "Words in this order"],
];
function searchHelp(anchor) {
  const open = el("web-more-menu");
  closeMenus();
  if (open && open.dataset.owner === "help") return; // second click closes it
  const box = node("div", "mt-flyout mt-flyout--context web-advsearch web-searchhelp-box");
  box.id = "web-more-menu";
  box.dataset.owner = "help";
  box.setAttribute("role", "dialog");
  box.setAttribute("aria-label", t("Search help"));
  box.tabIndex = -1;
  box.appendChild(node("h3", "web-advsearch__title", t("Search help")));
  const list = node("dl", "web-searchhelp");
  for (const [example, meaning] of SEARCH_HELP) list.append(node("dt", "", example), node("dd", "", t(meaning)));
  box.appendChild(list);
  box.appendChild(node("p", "web-advsearch__hint", t("Combine them with spaces: a message must match every part (there is no OR). Plain words are looked for in senders, recipients, subject and text, from the start of a word, ignoring case and accents.")));
  anchor.setAttribute("aria-expanded", "true");
  const observer = new MutationObserver(() => {
    if (!box.isConnected) {
      anchor.setAttribute("aria-expanded", "false");
      observer.disconnect();
    }
  });
  observer.observe(document.body, { childList: true });
  placeMenu(box, anchor.closest(".web-search"), null, 460);
  box.focus();
}

// Contacts, events and tasks with every plain search word, a few of each
// above the mail results; each opens its app.
const OTHER_RESULTS = 5;
async function otherResults(terms) {
  const box = el("web-other");
  const load = ++shared.otherLoad;
  box.hidden = true;
  box.textContent = "";
  if (!terms.length) return;
  const session = state.token;
  const day =(offset) => new Date(Date.now() + offset * 86400000).toISOString().slice(0, 10);
  const [contacts, events, tasks] = await Promise.all([
    shared.contactsCache.length ? shared.contactsCache : loadContacts().catch(() => []),
    api(`/calendar/events?from=${day(-90)}&to=${day(365)}`).then((data) => data.events || []).catch(() => []),
    api("/tasks").then((data) => data.tasks || []).catch(() => []),
  ]);
  // A newer search, the search ended, or another session (sign-out) since.
  if (load !== shared.otherLoad || !state.search || state.token !== session) return;
  const matches = (...texts) => {
    const text = fold(texts.filter(Boolean).join(" "));
    return terms.every((term) => text.includes(term));
  };
  const when = (e) => (e.all_day ? new Date(`${e.start.slice(0, 10)}T00:00:00`) : new Date(e.start));
  const seen = new Set();
  const groups = [
    [t("Contacts"), "Contact", contacts.filter((c) => matches(ctName(c), c.email, ...(c.emails || []).map((e) => e.value))),
      (c) => [ctName(c), c.email || ""],
      (c) => { ctState.selected = c.uid; openPeople(); }],
    // A repeating event is listed once, at its first occurrence in the range.
    [t("Events"), "Calendar", events.filter((e) => matches(e.summary, e.location)).sort((a, b) => when(a) - when(b)).filter((e) => !seen.has(e.uid) && seen.add(e.uid)),
      (e) => [e.summary || t("(no title)"), [when(e).toLocaleDateString(LOCALE), e.location].filter(Boolean).join(" · ")],
      (e) => {
        // That day in day view, with nothing filtering it out (the saved view is kept).
        if (!calState.date) calState.sideClosed = calOpt("side", "open") === "closed";
        calState.date = calDay(when(e));
        calState.mini = calState.date;
        calState.view = "day";
        calState.scroll = undefined;
        calState.search = "";
        calState.hidden.delete(e.owner);
        openCalendar();
      }],
    [t("Tasks"), "CheckList", tasks.filter((task) => matches(task.summary)),
      (task) => [task.summary, task.due || ""],
      (task) => { tdState.list = task.completed ? "completed" : "all"; tdState.q = ""; tdState.selected = task.uid; openTasks(); }],
  ];
  for (const [title, iconName, items, describe, openItem] of groups) {
    if (!items.length) continue;
    box.appendChild(node("h2", "web-other__title", title));
    for (const item of items.slice(0, OTHER_RESULTS)) {
      const [name, detail] = describe(item);
      const row = node("button", "web-other__item");
      row.type = "button";
      row.append(icon(iconName), node("span", "web-other__name", name), node("span", "web-other__detail", detail));
      row.addEventListener("click", () => openItem(item));
      box.appendChild(row);
    }
  }
  box.hidden = !box.childNodes.length;
}

// Leave a server search: back to the folder it started from.
function endSearch() {
  searchAbort?.abort();
  if (!state.search) return false;
  openFolder(state.searchHome);
  return true;
}




// ---- resizable panes -------------------------------------------------------

// Drag a handle (or arrow keys on it) to resize the pane before it; each
// width is kept per browser. CSS variables, so narrow layouts ignore them.
const PANES = { nav: ["--nav-width", 160, 400], list: ["--list-width", 280, 900] };

// Side effects, run once by web.js after every module has loaded.
export function boot() {
  document.addEventListener("click", (event) => {
    const target = event.target.closest("[data-action]");
    if (!target) {
      if (!event.target.closest("#web-more-menu, #web-launcher")) closeMenus();
      return;
    }
    const action = target.dataset.action;
    if (action === "app-launcher") {
      const launcher = el("web-launcher");
      launcher.hidden = !launcher.hidden;
      target.setAttribute("aria-expanded", String(!launcher.hidden));
      if (!launcher.hidden) launcher.querySelector("a")?.focus();
      return;
    }
    event.preventDefault();
    if (action === "more-actions") {
      moreMenu(target);
      return;
    }
    const bulkActions = {
      "move-to": () => moveToFolder(target),
      "mark-read": () => setFlag("\\Seen", true),
      "mark-unread": () => setFlag("\\Seen", false),
      flag: () => setFlag("\\Flagged", true),
      "clear-selection": clearChecked,
    };
    if (bulkActions[action]) {
      if (action !== "move-to") closeMenus(); // that one toggles its own menu
      bulkActions[action]();
      return;
    }
    if (action === "list-options") {
      folderMenu(target);
      return;
    }
    if (action === "search-scope") {
      scopeMenu(target);
      return;
    }
    if (action === "search-advanced") {
      advancedSearch(target);
      return;
    }
    if (action === "search-help") {
      searchHelp(target);
      return;
    }
    if (action === "quick-filter") {
      quickFilterMenu(target);
      return;
    }
    if (action === "me") {
      accountMenu(target);
      return;
    }
    closeMenus();
    if (action === "compose") openCompose("new");
    else if (action === "reply" || action === "reply-all" || action === "forward") openCompose(action);
    else if (action === "delete") act("/mail/delete", { folder: state.folder, uids: selection() }, t("Deleted."));
    else if (action === "archive") moveTo("Archive", t("Archived."));
    else if (action === "settings") openSettings();
    else if (action === "new-folder") newFolder();
    else if (action === "clear-search") {
      el("web-search").value = "";
      el("web-search-clear").hidden = true;
      if (!endSearch()) renderList();
    } else if (action === "calendar") openCalendar();
    else if (action === "people") openPeople();
    else if (action === "tasks") openTasks();
    else if (action === "unavailable") toast(target.dataset.feature ? t("{app} is not available yet.", { app: t(target.dataset.feature) }) : t("This app is not available yet."));
    else toast(t("This is not available yet."));
  });
  el("web-search").addEventListener("input", () => {
    el("web-search-clear").hidden = !el("web-search").value;
    if (!el("web-search").value) {
      if (!endSearch()) loadMessages();
    } else renderList();
  });
  // Typing filters the list; Enter searches on the server (headers and text)
  // in this folder or, picked in the box, in all folders. from:/to:/cc:
  // suggest contacts and recent correspondents (Enter then picks one).
  attachSuggestions(el("web-search"), true);
  el("web-search").addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.defaultPrevented && el("web-search").value.trim()) runSearch();
  });
  el("web-thread-toggle").addEventListener("click", () => {
    state.threads = !state.threads;
    localSetting("rmail.web.threads", state.threads ? "1" : "0");
    el("web-thread-toggle").setAttribute("aria-pressed", String(state.threads));
    openFolder(state.folder);
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeMenus();
    if (event.target.closest("input, textarea, [contenteditable]") || el("web-view")) return;
    if (event.key === "Delete" && selection().length && !el("web-settings") && !el("web-compose") && !document.querySelector(".mt-dialog-backdrop")) {
      act("/mail/delete", { folder: state.folder, uids: selection() }, t("Deleted."));
    }
  });
  // Ctrl+A ticks every listed conversation; Esc clears the ticks.
  document.addEventListener("keydown", (event) => {
    if (!state.token || event.target.closest("input, textarea, select, [contenteditable]") || el("web-compose") || el("web-settings") || el("web-view")) return;
    if (document.querySelector(".mt-dialog-backdrop, #web-more-menu")) return;
    if (event.key === "Escape" && state.checked.size) {
      clearChecked();
    } else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "a" && state.rowGroups.length && !state.search?.all) {
      event.preventDefault();
      for (const group of state.rowGroups) state.checked.set(group[0].uid, group.map((m) => m.uid));
      showChecked();
    }
  });
  for (const handle of document.querySelectorAll(".web-splitter")) {
    const key = `rmail.web.pane.${handle.dataset.pane}`;
    const [variable, min, max] = PANES[handle.dataset.pane];
    const pane = handle.previousElementSibling;
    const main = handle.parentElement;
    handle.setAttribute("aria-valuemin", String(min));
    handle.setAttribute("aria-valuemax", String(max));
    const width = () => Math.round(pane.getBoundingClientRect().width);
    const set = (value, save) => {
      const px = Math.round(Math.max(min, Math.min(max, main.clientWidth / 2 || max, value)));
      main.style.setProperty(variable, `${px}px`);
      handle.setAttribute("aria-valuenow", String(px));
      if (save) localSetting(key, String(px));
    };
    const saved = Number(localSetting(key));
    if (saved) set(saved);
    else handle.setAttribute("aria-valuenow", String(width()));
    handle.addEventListener("pointerdown", (event) => {
      event.preventDefault();
      handle.setPointerCapture(event.pointerId);
      const from = event.clientX - width();
      const move = (e) => set(e.clientX - from);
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
      const step = { ArrowLeft: -16, ArrowRight: 16 }[event.key];
      if (!step) return;
      event.preventDefault();
      set(width() + step, true);
    });
  }
}
