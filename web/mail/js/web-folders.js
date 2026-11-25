// Rmail web client: folders. An ES module; web.js loads every module, then starts them.
import { COLLAPSED_KEY, FOLDER_ICONS, api, el, i18n, icon, localSetting, node, state, t, toast } from "/assets/web-core.js";
import { openFolder } from "/assets/web-list.js";
import { folderMenu } from "/assets/web-folderadmin.js";
// ---- folders -------------------------------------------------------------

// "INBOX.IT" -> "Inbox / IT": subfolders use "." as the separator.
export function folderLabel(name) {
  return name.split(".").map((part, i) => (i === 0 ? i18n.folderName(part) : part)).join(" / ");
}

// Children directly under their parent, parents in the server's order.
function folderTree(folders) {
  const rank = new Map();
  folders.forEach((folder, i) => {
    const top = folder.name.split(".")[0].toLowerCase();
    if (!rank.has(top)) rank.set(top, i);
  });
  const key = (folder) => rank.get(folder.name.split(".")[0].toLowerCase());
  return folders.slice().sort((a, b) => key(a) - key(b) || a.name.localeCompare(b.name));
}

// A folder's icon: its chosen style, else the standard one.
export function folderIcon(name) {
  const style = state.folderStyles[name] || {};
  const span = icon(style.icon || FOLDER_ICONS[name.toLowerCase()] || "Folder");
  if (style.color) span.style.color = style.color;
  return span;
}

// Collapsed parent folders, remembered per browser.
function collapsedFolders() {
  try {
    return new Set(JSON.parse(localSetting(COLLAPSED_KEY) || "[]"));
  } catch (_) {
    return new Set();
  }
}

export async function loadFolders() {
  const data = await api("/mail/folders");
  state.folders = data.folders;
  renderFolders();
}

export function renderFolders() {
  const data = { folders: state.folders };
  const nav = el("web-nav");
  nav.textContent = "";
  const collapsed = collapsedFolders();
  // Folder names are case-sensitive; only INBOX is matched in any case.
  const under = (parent, name) =>
    parent.toUpperCase() === "INBOX" ? name.toUpperCase().startsWith("INBOX.") : name.startsWith(`${parent}.`);
  const toggleFolder = (name) => {
    if (collapsed.has(name)) collapsed.delete(name);
    else collapsed.add(name);
    localSetting(COLLAPSED_KEY, JSON.stringify([...collapsed]));
    renderFolders();
    nav.querySelector(`.web-nav__item[data-folder="${CSS.escape(name)}"]`)?.focus();
  };
  // Standard folders always show; others when subscribed (shared with IMAP apps) or
  // holding unread mail, so folders that Sieve fileinto created are not missed.
  const shown = (folder) =>
    state.allFolders ||
    folder.subscribed ||
    folder.unread > 0 ||
    folder.name === state.folder ||
    FOLDER_ICONS[folder.name.toLowerCase()];
  const hidden = data.folders.filter((folder) => !shown(folder)).length;
  // Inside a collapsed parent that is itself listed: hidden.
  const folded = (folder) => data.folders.some((p) => collapsed.has(p.name) && shown(p) && under(p.name, folder.name));
  for (const folder of folderTree(data.folders)) {
    if (!shown(folder) || folded(folder)) continue;
    const item = node("button", "web-nav__item");
    item.type = "button";
    item.dataset.folder = folder.name;
    const depth = folder.name.split(".").length - 1;
    if (depth) item.style.paddingLeft = `calc(18px + ${depth * 16}px)`;
    if (folder.name === state.folder) item.classList.add("is-selected");
    // A collapsed parent counts its subfolders' unread mail too.
    const children = data.folders.filter((f) => under(folder.name, f.name));
    const closed = children.length > 0 && collapsed.has(folder.name);
    const unread = folder.unread + (closed ? children.reduce((sum, f) => sum + f.unread, 0) : 0);
    if (unread > 0) item.classList.add("is-unread");
    if (children.length) {
      // Not a nested button (the row is one): arrow keys toggle it from the keyboard.
      const caret = node("span", "web-nav__caret");
      caret.appendChild(icon(closed ? "ChevronRightSmall" : "ChevronDownSmall"));
      caret.title = closed ? t("Expand") : t("Collapse");
      caret.style.left = `${depth * 16}px`;
      caret.addEventListener("click", (event) => {
        event.stopPropagation();
        toggleFolder(folder.name);
      });
      item.setAttribute("aria-expanded", String(!closed));
      item.addEventListener("keydown", (event) => {
        if ((event.key === "ArrowLeft" && !closed) || (event.key === "ArrowRight" && closed)) {
          event.preventDefault();
          toggleFolder(folder.name);
        }
      });
      item.appendChild(caret);
    }
    item.appendChild(folderIcon(folder.name));
    item.appendChild(node("span", "web-nav__name", depth ? folder.name.split(".").pop() : folderLabel(folder.name)));
    if (unread > 0) item.appendChild(node("span", "web-nav__count", String(unread)));
    if (!folder.subscribed) item.classList.add("is-unsubscribed");
    item.addEventListener("click", () => openFolder(folder.name));
    item.addEventListener("contextmenu", (event) => {
      event.preventDefault();
      folderMenu(null, folder.name, { x: event.clientX, y: event.clientY });
    });
    nav.appendChild(item);
  }
  if (hidden || state.allFolders) {
    const toggle = node(
      "button",
      "mt-btn mt-btn--link web-nav__more",
      state.allFolders ? t("Show subscribed folders only") : hidden === 1 ? t("Show 1 unsubscribed folder") : t("Show {count} unsubscribed folders", { count: hidden })
    );
    toggle.type = "button";
    toggle.addEventListener("click", () => {
      state.allFolders = !state.allFolders;
      loadFolders().catch((error) => toast(error.message, "error"));
    });
    nav.appendChild(toggle);
  }
}

export function findFolder(name) {
  return state.folders.find((f) => f.name.toLowerCase() === name.toLowerCase());
}
