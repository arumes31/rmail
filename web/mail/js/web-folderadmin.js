// Rmail web client: folderadmin. An ES module; web.js loads every module, then starts them.
import { FOLDER_STYLE_ICONS, PINNED, STYLE_COLORS, api, el, node, state, t, toast } from "/assets/web-core.js";
import { findFolder, folderLabel, loadFolders, renderFolders } from "/assets/web-folders.js";
import { hasKeyword, openFolder, pageSize, renderList, saveStyles } from "/assets/web-list.js";
import { closeMenus, placeMenu } from "/assets/web-commands.js";
import { labelled } from "/assets/web-calendar.js";
// ---- folders: create, rename, delete ----------------------------------------

export function askText(title, value, confirmLabel, run) {
  const field = node("input", "mt-input");
  field.value = value || "";
  dialog(title, field, confirmLabel, run);
}

// A modal with one control (input or select; a plain text node asks to confirm).
export function dialog(title, field, confirmLabel, run, allowEmpty) {
  const backdrop = node("div", "mt-dialog-backdrop");
  const box = node("div", "mt-dialog");
  box.setAttribute("role", "dialog");
  box.setAttribute("aria-modal", "true");
  const head = node("div", "mt-dialog__head");
  head.appendChild(node("h2", "mt-dialog__title", title));
  const body = node("div", "mt-dialog__body");
  const asks = field.tagName === "INPUT" || field.tagName === "SELECT";
  if (asks) field.setAttribute("aria-label", title);
  body.appendChild(field);
  const foot = node("div", "mt-dialog__foot");
  const ok = node("button", "mt-btn mt-btn--primary", confirmLabel);
  ok.type = "button";
  const cancel = node("button", "mt-btn", t("Cancel"));
  cancel.type = "button";
  foot.append(ok, cancel);
  box.append(head, body, foot);
  backdrop.appendChild(box);
  const close = () => backdrop.remove();
  cancel.addEventListener("click", close);
  const submit = async () => {
    const value = asks ? field.value.trim() : "";
    if (asks && !value && !allowEmpty) return;
    if ((await run(value)) !== false) close();
  };
  ok.addEventListener("click", submit);
  backdrop.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && field.tagName === "INPUT") submit();
    if (event.key === "Escape") close();
  });
  el("web-dialog-host").appendChild(backdrop);
  (asks ? field : ok).focus();
}

async function folderAction(path, body, done) {
  try {
    await api(path, { method: "POST", body });
    toast(done);
    await loadFolders();
    return true;
  } catch (error) {
    toast(error.message, "error");
    return false;
  }
}

// Subfolders are "Parent.Child" (the Maildir hierarchy separator); "/" is
// accepted as the separator people usually type.
function folderPath(parent, name) {
  const child = name.trim().replace(/\//g, ".").replace(/^\.+|\.+$/g, "");
  return parent ? `${parent}.${child}` : child;
}

export function newFolder(parent) {
  askText(parent ? t("New subfolder of {folder}", { folder: folderLabel(parent) }) : t("New folder"), "", t("Create"), (name) =>
    folderAction("/mail/folders", { name: folderPath(parent, name) }, t("Folder created.")));
}

// The folder's colour and icon in the folder list (saved with the preferences).
function folderStyle(name) {
  const style = state.folderStyles[name] || {};
  const pick = (label, list, value) => {
    const select = node("select", "mt-select");
    for (const [key, text] of [["", "Default"], ...list]) {
      const option = node("option", "", t(text));
      option.value = key;
      select.appendChild(option);
    }
    select.value = value || "";
    return [select, labelled(`${label} `, select)];
  };
  const [color, colorRow] = pick(t("Colour"), STYLE_COLORS, style.color);
  const [iconName, iconRow] = pick(t("Icon"), FOLDER_STYLE_ICONS, style.icon);
  const box = node("div", "web-folder-style");
  box.append(colorRow, iconRow);
  dialog(t("Colour and icon of {folder}", { folder: folderLabel(name) }), box, t("Save"), async () => {
    const styles = { ...state.folderStyles };
    if (color.value || iconName.value) styles[name] = { color: color.value, icon: iconName.value };
    else delete styles[name];
    if (!(await saveStyles({ folder_styles: styles }))) return false;
    state.folderStyles = styles;
    renderFolders();
    return true;
  });
}

// Load pages until the first message on or before the picked day is listed
// (pinned mail aside; the list is newest first by arrival), then scroll to it.
// shortcut: stops after JUMP_PAGES pages; a server-side offset would reach further.
const JUMP_PAGES = 20;
function jumpToDate() {
  const field = node("input", "mt-input");
  field.type = "date";
  dialog(t("Jump to date"), field, t("Go"), async (value) => {
    const end = new Date(`${value}T23:59:59`).getTime();
    if (Number.isNaN(end) || state.jumping) return false; // a second Go while pages load
    const folder = state.folder;
    // Arrival time, the list's order; the sender's Date header only when that does not parse.
    const time = (m) => {
      const arrived = new Date(m.internal_date).getTime();
      return Number.isNaN(arrived) ? new Date(m.date).getTime() : arrived;
    };
    const found = () => state.messages.findIndex((m) => !hasKeyword(m, PINNED) && time(m) <= end);
    let at = found();
    state.jumping = true;
    // Where "Load more" would go on (a reload keeps only the page at state.offset).
    let next = state.offset + pageSize();
    try {
      for (let page = 0; at < 0 && page < JUMP_PAGES && next < state.total; page++) {
        const data = await api(`/mail/messages?folder=${encodeURIComponent(folder)}&offset=${next}&limit=200`);
        if (folder !== state.folder || state.search) return true;
        if (!data.messages.length) break;
        state.messages = state.messages.concat(data.messages);
        state.total = data.total;
        next += data.messages.length;
        // "Load more" goes on after what is listed.
        state.offset = next - pageSize();
        at = found();
      }
    } catch (error) {
      toast(error.message, "error");
    } finally {
      state.jumping = false;
    }
    renderList();
    const target = at < 0 ? null : state.messages.slice(at).find((m) => state.rowGroups.some((g) => g.includes(m)));
    const group = target && state.rowGroups.find((g) => g.includes(target));
    const row = group && el("web-messages").querySelector(`.web-row[data-uid="${group[0].uid}"]`);
    if (!row) {
      toast(state.messages.length < state.total
        ? t("No message on or before that date in the newest {count}.", { count: state.messages.length })
        : t("No message on or before that date."));
      return true;
    }
    row.scrollIntoView({ block: "center" });
    row.focus({ preventScroll: true });
    row.classList.add("is-jumped");
    window.setTimeout(() => row.classList.remove("is-jumped"), 2000);
    return true;
  });
}

export function folderMenu(anchor, name = state.folder, at) {
  closeMenus();
  const menu = node("div", "mt-flyout mt-flyout--context");
  menu.id = "web-more-menu";
  const folder = findFolder(name) || { name, subscribed: true };
  const entries = [[t("New subfolder"), () => newFolder(folder.name)], [t("Colour and icon…"), () => folderStyle(folder.name)]];
  // From the list's options button: the open folder's list.
  if (anchor && !state.search) entries.unshift([t("Jump to date…"), jumpToDate]);
  if (folder.unread > 0) entries.unshift([t("Mark all as read"), async () => {
    if (!(await folderAction("/mail/folders/read", { name: folder.name }, t("All messages marked as read.")))) return;
    // In place: keeps loaded pages and search results on screen.
    for (const m of state.messages) if ((m.folder || state.folder) === folder.name) m.seen = true;
    renderList();
  }]);
  if (folder.name.toUpperCase() !== "INBOX") entries.push(
    [folder.subscribed ? t("Unsubscribe") : t("Subscribe"), async () => {
      if (await folderAction("/mail/folders/subscribe", { name: folder.name, subscribed: !folder.subscribed },
        folder.subscribed ? t("Unsubscribed. Mail apps hide the folder.") : t("Subscribed."))) {
        renderList();
      }
    }],
    [t("Rename folder"), () =>
      askText(t("Rename folder"), folder.name, t("Rename"), async (to) => {
        to = folderPath("", to);
        const ok = await folderAction("/mail/folders/rename", { from: folder.name, to }, t("Folder renamed."));
        if (ok && folder.name === state.folder) openFolder(to);
        return ok;
      })],
    [t("Delete folder"), () =>
      askText(t("Type {folder} to delete the folder and its messages", { folder: folderLabel(folder.name) }), "", t("Delete"), async (typed) => {
        if (typed !== folder.name && typed !== folderLabel(folder.name)) {
          toast(t("The name does not match."), "error");
          return false;
        }
        const ok = await folderAction("/mail/folders/delete", { name: folder.name }, t("Folder deleted."));
        if (ok && folder.name === state.folder) openFolder("INBOX");
        return ok;
      })],
  );
  if (["trash", "junk"].includes(folder.name.toLowerCase())) {
    entries.unshift([t("Empty folder"), () =>
      dialog(t("Empty {folder}", { folder: folderLabel(folder.name) }), node("p", "", t("All messages in this folder are deleted for good.")), t("Empty"), async () => {
        const ok = await folderAction("/mail/folders/empty", { name: folder.name }, t("Folder emptied."));
        if (ok && folder.name === state.folder) openFolder(state.folder);
        return ok;
      })]);
  }
  for (const [label, run] of entries) {
    const item = node("button", "mt-flyout__item", label);
    item.type = "button";
    item.addEventListener("click", () => {
      closeMenus();
      run();
    });
    menu.appendChild(item);
  }
  placeMenu(menu, anchor, at, 180);
}
