// Rmail web client: list. An ES module; web.js loads every module, then starts them.
import { LOCALE, PAGE, PINNED, STYLE_COLORS, api, el, icon, node, shared, state, t, toast } from "/assets/web-core.js";
import { findFolder, folderLabel } from "/assets/web-folders.js";
import { clearReading, openMessage } from "/assets/web-reader.js";
import { abortSearch, act, closeMenus, moreMenu, moveTo, placeMenu, searchMore, selection, setCommandsEnabled, setFlag } from "/assets/web-commands.js";
import { addressesOf } from "/assets/web-compose.js";
import { askText, dialog } from "/assets/web-folderadmin.js";
import { loadContacts } from "/assets/web-calendar.js";
// ---- message list --------------------------------------------------------

export function initials(from) {
  const name = from.replace(/<[^>]*>/g, "").replace(/"/g, "").trim() || from;
  const parts = name.split(/\s+/).filter(Boolean);
  return ((parts[0] || "?")[0] + ((parts[1] || "")[0] || "")).toUpperCase();
}

function senderName(from) {
  const match = from.match(/^\s*"?([^"<]+?)"?\s*</);
  return (match ? match[1] : from).trim() || t("(unknown sender)");
}

// ---- pins and labels (IMAP keywords) -----------------------------------------

const isLabel = (keyword) => !/^[$\\]/.test(keyword);
export const hasKeyword = (message, keyword) => (message.keywords || []).some((k) => k.toLowerCase() === keyword.toLowerCase());
// An IMAP atom of up to 64 characters, not starting with "$" (reserved for keywords like $Pinned).
const validLabel = (name) => name.length <= 64 && /^[\x21-\x7e]+$/.test(name) && !/^\$|[(){%*"\\\]]/.test(name);

// The chosen colour, else a steady one from the palette.
function labelColor(name) {
  if (state.labelColors[name]) return state.labelColors[name];
  let hash = 0;
  for (const ch of name) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
  return STYLE_COLORS[hash % STYLE_COLORS.length][0];
}

export function labelChips(keywords) {
  return (keywords || []).filter(isLabel).map((name) => {
    const chip = node("span", "web-label", name);
    chip.style.setProperty("--label", labelColor(name));
    return chip;
  });
}

// Coloured labels from the preferences and those on the listed mail.
function knownLabels() {
  const names = new Map(Object.keys(state.labelColors).map((name) => [name.toLowerCase(), name]));
  for (const message of state.messages) {
    for (const k of message.keywords || []) if (isLabel(k) && !names.has(k.toLowerCase())) names.set(k.toLowerCase(), k);
  }
  return [...names.values()].sort((a, b) => a.localeCompare(b));
}

function selectedMessages() {
  const uids = new Set(selection());
  return state.messages.filter((m) => uids.has(m.uid) && (!m.folder || m.folder === state.folder));
}

export async function saveStyles(body) {
  try {
    await api("/mail/styles", { method: "POST", body });
    return true;
  } catch (error) {
    toast(error.message, "error");
    return false;
  }
}

// "Label ›": every label with a tick when all selected messages have it.
export function labelChoices() {
  const chosen = selectedMessages();
  const list = node("div", "web-submenu__list");
  for (const name of knownLabels()) {
    const on = chosen.length > 0 && chosen.every((m) => hasKeyword(m, name));
    const choice = node("button", "mt-flyout__item", name);
    choice.type = "button";
    choice.setAttribute("role", "menuitemcheckbox");
    choice.setAttribute("aria-checked", String(on));
    const mark = icon("CheckMark");
    mark.style.visibility = on ? "visible" : "hidden";
    const dot = node("span", "web-label-dot");
    dot.style.background = labelColor(name);
    choice.prepend(mark, dot);
    choice.addEventListener("click", () => {
      closeMenus();
      setFlag(name, !on);
    });
    list.appendChild(choice);
  }
  if (!list.children.length) list.appendChild(node("div", "mt-flyout__item", t("No labels yet")));
  const parts = [list, node("div", "mt-flyout__sep")];
  for (const [label, run] of [[t("New label…"), newLabel], [t("Manage labels…"), manageLabels]]) {
    const item = node("button", "mt-flyout__item", label);
    item.type = "button";
    item.addEventListener("click", () => {
      closeMenus();
      run();
    });
    parts.push(item);
  }
  return parts;
}

// A new label gets the next palette colour and goes on the selected mail.
function newLabel() {
  const target = { folder: state.folder, uids: selection() };
  askText(t("New label"), "", t("Add"), async (typed) => {
    if (!validLabel(typed)) {
      toast(t("A label is one word (no spaces) of up to 64 characters and does not start with $."), "error");
      return false;
    }
    const name = knownLabels().find((known) => known.toLowerCase() === typed.toLowerCase()) || typed;
    if (!state.labelColors[name]) {
      const colors = { ...state.labelColors, [name]: STYLE_COLORS[Object.keys(state.labelColors).length % STYLE_COLORS.length][0] };
      if (await saveStyles({ label_colors: colors })) state.labelColors = colors;
    }
    if (target.uids.length) await setFlag(name, true, target);
    return true;
  });
}

// Recolour labels or forget them (messages keep the label itself).
function manageLabels() {
  const colors = { ...state.labelColors };
  const box = node("div", "web-labels");
  const render = () => {
    box.textContent = "";
    const names = [...new Set([...Object.keys(colors), ...knownLabels()])].sort((a, b) => a.localeCompare(b));
    if (!names.length) box.appendChild(node("p", "web-setting__hint", t("No labels yet. Use “New label…” in the Label menu of a message.")));
    for (const name of names) {
      const row = node("div", "web-labels__row");
      const chip = node("span", "web-label", name);
      chip.style.setProperty("--label", colors[name] || labelColor(name));
      const color = node("select", "mt-select");
      color.setAttribute("aria-label", t("Colour of {name}", { name }));
      for (const [value, label] of STYLE_COLORS) {
        const option = node("option", "", t(label));
        option.value = value;
        color.appendChild(option);
      }
      color.value = colors[name] || labelColor(name);
      color.addEventListener("change", () => {
        colors[name] = color.value;
        chip.style.setProperty("--label", color.value);
      });
      const remove = node("button", "mt-btn mt-btn--link", t("Remove"));
      remove.type = "button";
      remove.addEventListener("click", () => {
        delete colors[name];
        render();
      });
      row.append(chip, color);
      if (colors[name]) row.appendChild(remove);
      box.appendChild(row);
    }
  };
  render();
  dialog(t("Labels"), box, t("Save"), async () => {
    if (!(await saveStyles({ label_colors: colors }))) return false;
    state.labelColors = colors;
    renderList();
    return true;
  });
}

function shortDate(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const now = new Date();
  return date.toDateString() === now.toDateString()
    ? date.toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" })
    : date.toLocaleDateString(LOCALE);
}

export async function openFolder(name) {
  abortSearch();
  if (state.search) {
    state.search = null;
    el("web-messages").classList.remove("is-search-all");
    el("web-search").value = "";
    el("web-search-clear").hidden = true;
    el("web-other").hidden = true;
    el("web-other").textContent = "";
  }
  state.folder = name;
  state.offset = 0;
  state.selected = null;
  state.selectedUids = [];
  state.checked.clear();
  clearReading();
  for (const item of el("web-nav").querySelectorAll(".web-nav__item")) {
    item.classList.toggle("is-selected", item.dataset.folder === name);
  }
  el("web-folder-title").textContent = folderLabel(name);
  await loadMessages();
}

// Conversations are grouped per page on the server, so that view loads bigger pages.
export function pageSize() {
  return state.threads ? 200 : PAGE;
}

let listSeq = 0;

export async function loadMessages() {
  const seq = ++listSeq;
  const folder = state.folder;
  try {
    const data = await api(
      `/mail/messages?folder=${encodeURIComponent(folder)}&offset=${state.offset}&limit=${pageSize()}`
    );
    if (seq !== listSeq || folder !== state.folder) return;
    state.messages = data.messages;
    state.total = data.total;
    renderList();
  } catch (error) {
    if (seq === listSeq) toast(error.message, "error");
  }
}

// Quick filters of the listed mail (also search results): key, label, test.
const QUICK_FILTERS = [
  ["all", "All", () => true],
  ["unread", "Unread", (m) => !m.seen],
  ["flagged", "Flagged", (m) => m.flagged],
  ["attachments", "With attachments", (m) => m.attachments],
  ["contacts", "From contacts", (m) => (state.contactAddresses || new Set()).has((addressesOf(m.from)[0] || "").toLowerCase())],
];

export function quickFilterMenu(anchor) {
  const open = el("web-more-menu");
  closeMenus();
  if (open && open.dataset.owner === "quick-filter") return; // second click closes it
  const menu = node("div", "mt-flyout mt-flyout--context web-scope-menu");
  menu.id = "web-more-menu";
  menu.dataset.owner = "quick-filter";
  menu.setAttribute("role", "menu");
  for (const [key, label] of QUICK_FILTERS) {
    const on = state.filter === key;
    const item = node("button", "mt-flyout__item", t(label));
    item.type = "button";
    item.setAttribute("role", "menuitemradio");
    item.setAttribute("aria-checked", String(on));
    item.prepend(on ? icon("CheckMark") : node("span", "icon"));
    item.addEventListener("click", async () => {
      closeMenus();
      if (key === "contacts" && !state.contactAddresses) {
        try {
          const addresses = new Set();
          for (const c of await loadContacts()) {
            for (const a of [c.email, ...(c.emails || []).map((e) => e.value)]) if (a) addresses.add(a.toLowerCase());
          }
          state.contactAddresses = addresses;
        } catch (error) {
          toast(error.message, "error");
          return;
        }
      }
      state.filter = key;
      anchor.setAttribute("aria-pressed", String(key !== "all"));
      el("web-filter-label").textContent = t(label);
      renderList();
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
  placeMenu(menu, anchor, null, 180);
  menu.querySelector('[aria-checked="true"]').focus();
}

// Message `uid` of the open folder: "All folders" results repeat UIDs across folders.
export function isListed(m, uid) {
  return m.uid === uid && (!m.folder || m.folder === state.folder);
}

export function visibleMessages() {
  const typed = el("web-search").value.trim().toLowerCase();
  // Operators and "phrases" are for the server search (Enter), not this filter.
  const query = state.search || /[":]/.test(typed) ? "" : typed;
  const keep = QUICK_FILTERS.find(([key]) => key === state.filter)[2];
  return state.messages.filter((m) => {
    if (!keep(m)) return false;
    if (!query) return true;
    return `${m.from} ${m.subject} ${m.to}`.toLowerCase().includes(query);
  });
}

// Rows to show: one per message, or in conversation view one per thread
// (newest message first; the server marks each message's thread).
export function conversations(messages) {
  if (!state.threads || state.search?.all) return messages.map((m) => [m]);
  const groups = new Map();
  for (const message of messages) {
    const key = message.thread === undefined ? `uid:${message.uid}` : String(message.thread);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(message);
  }
  return Array.from(groups.values());
}

export function renderList() {
  const list = el("web-messages");
  list.textContent = "";
  el("web-folder-count").textContent = state.total ? String(state.total) : "";
  const shown = visibleMessages();
  state.rowGroups = conversations(shown);
  // Ticks only for rows still listed: a filter or refresh must not leave hidden mail in a bulk action.
  const listed = new Set(state.rowGroups.map((group) => group[0].uid));
  const unlisted = [...state.checked.keys()].filter((uid) => !listed.has(uid));
  for (const uid of unlisted) state.checked.delete(uid);
  for (const [rowIndex, group] of state.rowGroups.entries()) {
    const message = group[0];
    const uids = group.map((m) => m.uid);
    const row = node("div", "web-row");
    row.setAttribute("role", "option");
    row.tabIndex = isListed(message, state.selected) || (state.selected === null && rowIndex === 0) ? 0 : -1;
    row.draggable = true;
    row.dataset.uid = String(message.uid);
    // "All folders" results: UIDs repeat across folders, so rows also carry their folder.
    if (message.folder) row.dataset.folder = message.folder;
    if (group.some((m) => !m.seen)) row.classList.add("is-unread");
    if (isListed(message, state.selected)) {
      row.classList.add("is-selected");
      row.setAttribute("aria-selected", "true");
    }
    // Ticks the conversation for bulk actions (shown over the avatar on hover).
    const check = node("input", "web-row__check");
    check.type = "checkbox";
    check.checked = state.checked.has(message.uid);
    check.title = t("Select");
    check.setAttribute("aria-label", t("Select message"));
    check.addEventListener("click", (event) => {
      event.stopPropagation();
      toggleChecked(message.uid, uids);
    });
    row.classList.toggle("is-checked", check.checked);
    if (state.search?.all) row.appendChild(node("span", "mt-avatar web-row__avatar", initials(message.from)));
    else row.append(check, node("span", "mt-avatar web-row__avatar", initials(message.from)));
    const main = node("div", "web-row__main");
    const line1 = node("div", "web-row__line1");
    line1.appendChild(node("span", "web-row__sender", senderName(message.from)));
    const side = node("span", "web-row__side");
    const flags = node("span", "web-row__flags");
    const inAttachment = group.some((m) => m.in_attachment);
    if (inAttachment || group.some((m) => m.attachments)) {
      const clip = Object.assign(icon("Attach"), { className: `icon icon--Attach is-attachment${inAttachment ? " is-match" : ""}` });
      if (inAttachment) {
        clip.setAttribute("aria-hidden", "false");
        clip.setAttribute("role", "img");
        clip.setAttribute("aria-label", t("Match in attachment"));
        clip.title = t("Match in attachment");
      }
      flags.appendChild(clip);
    }
    if (group.some((m) => m.flagged)) flags.appendChild(icon("FlagSolid"));
    if (group.some((m) => hasKeyword(m, PINNED))) {
      const pin = Object.assign(icon("Pinned"), { className: "icon icon--Pinned is-pinned" });
      pin.setAttribute("aria-hidden", "false");
      pin.setAttribute("role", "img");
      pin.setAttribute("aria-label", t("Pinned"));
      flags.prepend(pin);
    }
    side.appendChild(flags);
    side.appendChild(node("span", "web-row__date", shortDate(message.date || message.internal_date)));
    line1.appendChild(side);
    main.appendChild(line1);
    const subjectLine = node("div", "web-row__subject", message.subject || t("(no subject)"));
    if (group.length > 1) subjectLine.prepend(node("span", "web-row__threadcount", String(group.length)));
    if (message.folder) subjectLine.prepend(node("span", "web-row__folder", folderLabel(message.folder)));
    const labels = [...new Set(group.flatMap((m) => m.keywords || []))];
    subjectLine.append(...labelChips(labels));
    main.appendChild(subjectLine);
    row.appendChild(main);
    // Ctrl/Cmd+click ticks one more, Shift+click a range, a plain click opens.
    // A result from "All folders" acts in its own folder.
    const open = (focusPane = false) => {
      if (message.folder) state.folder = message.folder;
      return openMessage(message.uid, uids, focusPane);
    };
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        if (state.checked.size) clearChecked();
        state.anchor = message.uid;
        open(true);
      } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        const next = event.key === "ArrowDown" ? row.nextElementSibling : row.previousElementSibling;
        if (next && next.classList.contains("web-row")) {
          event.preventDefault();
          row.tabIndex = -1;
          next.tabIndex = 0;
          next.focus();
        }
      }
    });
    row.addEventListener("click", (event) => {
      if (Date.now() - (row.swipedAt || 0) < 500) return; // the end of a swipe
      const bulk = !state.search?.all;
      if (bulk && (event.ctrlKey || event.metaKey)) return toggleChecked(message.uid, uids);
      if (bulk && event.shiftKey && state.anchor !== null) return checkRange(message.uid);
      if (state.checked.size) clearChecked();
      state.anchor = message.uid;
      open();
    });
    row.addEventListener("contextmenu", async (event) => {
      event.preventDefault();
      const at = { x: event.clientX, y: event.clientY };
      if (state.checked.size && state.checked.has(message.uid)) return moreMenu(null, at);
      if (state.checked.size) clearChecked();
      if (state.selected !== message.uid || !shared.current || (message.folder && message.folder !== state.folder)) await open();
      moreMenu(null, at);
    });
    swipeRow(row, message.folder || state.folder, uids);
    list.appendChild(row);
  }
  if (!state.search && state.offset + pageSize() < state.total) {
    const more = node("button", "mt-btn mt-btn--link", t("Load more"));
    more.type = "button";
    const folder = state.folder;
    let loading = false;
    const loadMore = async () => {
      if (loading || state.jumping || folder !== state.folder) return;
      loading = true;
      more.textContent = t("Loading…");
      const seq = ++listSeq;
      const offset = state.offset + pageSize();
      const data = await api(
        `/mail/messages?folder=${encodeURIComponent(folder)}&offset=${offset}&limit=${pageSize()}`
      ).catch((error) => {
        if (seq === listSeq) toast(error.message, "error");
      });
      if (data && seq === listSeq && folder === state.folder && !state.jumping) {
        state.offset = offset;
        state.messages = state.messages.concat(data.messages);
        renderList();
      } else {
        loading = false;
        more.textContent = t("Load more");
      }
    };
    more.addEventListener("click", loadMore);
    list.appendChild(more);
    // Scrolling to the end of the list loads the next page by itself.
    if ("IntersectionObserver" in window) {
      const watch = new IntersectionObserver((seen) => {
        if (seen.some((entry) => entry.isIntersecting)) {
          watch.disconnect();
          loadMore();
        }
      }, { rootMargin: "300px" });
      watch.observe(more);
    }
  }
  // A search page that stopped early (full, or too much mail read) goes on
  // with older mail on request: each page is a whole new scan.
  if (state.search?.next) {
    const more = node("button", "mt-btn mt-btn--link", t("Search older mail"));
    more.type = "button";
    more.addEventListener("click", () => {
      if (!searchMore()) return;
      more.disabled = true;
      more.textContent = t("Searching…");
    });
    list.appendChild(more);
  }
  const empty = el("web-list-empty");
  empty.hidden = shown.length > 0;
  if (!empty.hidden) {
    empty.textContent = "";
    empty.appendChild(icon("Mail"));
    empty.appendChild(node("div", "mt-empty__title", t("Nothing in this folder")));
  }
  list.classList.toggle("has-checks", state.checked.size > 0);
  if (unlisted.length) showChecked();
  setCommandsEnabled(state.selected !== null);
}

// Touch swipe on a row: left deletes, right archives (both offer Undo).
// A mostly vertical move is a scroll and is left to the browser.
const SWIPE_DISTANCE = 90;
function swipeRow(row, folder, uids) {
  const list = el("web-messages");
  let swipe = null;
  const reset = () => {
    swipe = null;
    row.style.transform = "";
    row.classList.remove("is-swipe-far");
    list.classList.remove("is-swipe-left", "is-swipe-right");
  };
  row.addEventListener("pointerdown", (event) => {
    if (event.pointerType === "touch") swipe = { x: event.clientX, y: event.clientY, dx: 0, on: false };
  });
  row.addEventListener("pointermove", (event) => {
    if (!swipe) return;
    const dx = event.clientX - swipe.x;
    const dy = event.clientY - swipe.y;
    if (!swipe.on) {
      if (Math.abs(dy) > 10 && Math.abs(dy) > Math.abs(dx)) return reset();
      if (Math.abs(dx) < 10) return;
      swipe.on = true;
      row.setPointerCapture(event.pointerId);
    }
    swipe.dx = dx;
    row.style.transform = `translateX(${dx}px)`;
    list.classList.toggle("is-swipe-left", dx < 0);
    list.classList.toggle("is-swipe-right", dx > 0);
    row.classList.toggle("is-swipe-far", Math.abs(dx) >= SWIPE_DISTANCE);
  });
  row.addEventListener("pointercancel", reset);
  row.addEventListener("pointerup", () => {
    if (!swipe || !swipe.on) return reset();
    const dx = swipe.dx;
    reset();
    row.swipedAt = Date.now();
    const archive = findFolder("Archive");
    // Delete in Trash is for good, with no Undo: too much for a stray swipe.
    if (dx <= -SWIPE_DISTANCE && !/^trash$/i.test(folder)) act("/mail/delete", { folder, uids }, t("Deleted."));
    else if (dx >= SWIPE_DISTANCE && archive && archive.name !== folder) moveTo("Archive", t("Archived."), uids, folder);
  });
}

// ---- drag messages onto a folder ---------------------------------------------

// A ticked row drags every ticked conversation; any other row just itself.
let mailDrag = null;
const dropFolder = (event) => {
  const item = mailDrag && event.target.closest?.(".web-nav__item[data-folder]");
  return item && item.dataset.folder !== mailDrag.from ? item : null;
};

// ---- bulk selection --------------------------------------------------------

function toggleChecked(uid, uids) {
  // The open conversation joins when the first other one is ticked.
  if (!state.checked.size && state.selected !== null && state.selected !== uid) {
    state.checked.set(state.selected, state.selectedUids.length ? state.selectedUids : [state.selected]);
  }
  if (state.checked.has(uid)) state.checked.delete(uid);
  else state.checked.set(uid, uids);
  state.anchor = uid;
  showChecked();
}

function checkRange(uid) {
  const keys = state.rowGroups.map((group) => group[0].uid);
  let from = keys.indexOf(state.anchor);
  let to = keys.indexOf(uid);
  if (from < 0 || to < 0) return;
  if (from > to) [from, to] = [to, from];
  for (const group of state.rowGroups.slice(from, to + 1)) state.checked.set(group[0].uid, group.map((m) => m.uid));
  showChecked();
}

export function clearChecked() {
  state.checked.clear();
  showChecked();
}

// Ticked rows: the reading pane says how many; the commands act on all of them.
export function showChecked() {
  const list = el("web-messages");
  const count = state.checked.size;
  list.classList.toggle("has-checks", count > 0);
  for (const row of list.querySelectorAll(".web-row")) {
    const on = state.checked.has(Number(row.dataset.uid));
    row.classList.toggle("is-checked", on);
    const box = row.querySelector(".web-row__check");
    if (box) box.checked = on;
    if (count) {
      row.classList.remove("is-selected");
      row.removeAttribute("aria-selected");
    }
  }
  if (!count) {
    if (state.selected === null) clearReading();
    return;
  }
  state.selected = null;
  state.selectedUids = [];
  clearReading();
  const empty = el("web-reading-empty");
  empty.textContent = "";
  empty.appendChild(icon("CheckList"));
  const messages = selection().length;
  empty.appendChild(node("div", "mt-empty__title", messages > count ? t("{count} selected ({messages} messages)", { count, messages }) : t("{count} selected", { count })));
  empty.appendChild(node("p", "web-setting__hint", t("The commands above act on all of them, or drag them onto a folder. Ctrl+click or Shift+click changes the selection, Ctrl+A selects all, Esc clears it.")));
  const clear = node("button", "mt-btn", t("Clear selection"));
  clear.type = "button";
  clear.addEventListener("click", clearChecked);
  empty.appendChild(clear);
}

// Side effects, run once by web.js after every module has loaded.
export function boot() {
  document.addEventListener("dragstart", (event) => {
    const row = event.target.closest?.(".web-row[data-uid]");
    if (!row) return;
    const uid = Number(row.dataset.uid);
    const group = state.rowGroups.find((g) => g[0].uid === uid && (g[0].folder || "") === (row.dataset.folder || ""));
    if (!group) return;
    const uids = state.checked.has(uid) ? selection() : group.map((m) => m.uid);
    mailDrag = { uids, from: group[0].folder || state.folder };
    event.dataTransfer.effectAllowed = "move";
    event.dataTransfer.setData("text/plain", uids.join(","));
    const ghost = node("div", "web-drag-ghost", uids.length === 1 ? t("Move 1 message") : t("Move {count} messages", { count: uids.length }));
    document.body.appendChild(ghost);
    event.dataTransfer.setDragImage(ghost, 12, 12);
    setTimeout(() => ghost.remove(), 0);
  });
  document.addEventListener("dragend", () => {
    mailDrag = null;
    document.querySelectorAll(".web-nav__item.is-drop").forEach((x) => x.classList.remove("is-drop"));
  });
  document.addEventListener("dragover", (event) => {
    const item = dropFolder(event);
    if (!item) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "move";
    document.querySelectorAll(".web-nav__item.is-drop").forEach((x) => x !== item && x.classList.remove("is-drop"));
    item.classList.add("is-drop");
  });
  document.addEventListener("dragleave", (event) => {
    const item = event.target.closest?.(".web-nav__item.is-drop");
    if (item && !item.contains(event.relatedTarget)) item.classList.remove("is-drop");
  });
  document.addEventListener("drop", (event) => {
    const item = dropFolder(event);
    if (!item) return;
    event.preventDefault();
    item.classList.remove("is-drop");
    const { uids, from } = mailDrag;
    mailDrag = null;
    const to = item.dataset.folder;
    act("/mail/move", { folder: from, uids, to }, uids.length === 1 ? t("Moved 1 message to {folder}.", { folder: folderLabel(to) }) : t("Moved {count} messages to {folder}.", { count: uids.length, folder: folderLabel(to) }));
  });
}
