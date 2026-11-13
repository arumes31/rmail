(() => {
  "use strict";

  // Rmail web client: mailbox sign-in, folders, message list, reading pane and
  // message actions over /api/v1/user/*. The session token lives in this tab's
  // sessionStorage only (cleared on sign-out or a 401).

  const el = (id) => document.getElementById(id);
  const TOKEN_KEY = "rmail.web.token";
  const PAGE = 50;
  const FOLDER_ICONS = {
    inbox: "Inbox",
    sent: "Send",
    drafts: "Edit",
    trash: "Delete",
    junk: "Blocked",
    archive: "Archive",
  };
  const state = {
    token: null,
    address: "",
    folders: [],
    folder: "INBOX",
    messages: [],
    total: 0,
    offset: 0,
    selected: null,
    unreadOnly: false,
  };

  function storage(action, value) {
    try {
      if (action === "get") return window.sessionStorage.getItem(TOKEN_KEY);
      if (action === "set") window.sessionStorage.setItem(TOKEN_KEY, value);
      if (action === "clear") window.sessionStorage.removeItem(TOKEN_KEY);
    } catch (_) {
      // Private mode or blocked storage: the session lasts for this page only.
    }
    return null;
  }

  function icon(name) {
    const span = document.createElement("span");
    span.className = `ms-Icon ms-Icon--${name}`;
    span.setAttribute("aria-hidden", "true");
    return span;
  }

  function node(tag, className, text) {
    const item = document.createElement(tag);
    if (className) item.className = className;
    if (text !== undefined) item.textContent = text;
    return item;
  }

  function toast(message, kind) {
    const item = node("div", kind === "error" ? "mt-toast mt-toast--error" : "mt-toast");
    item.appendChild(icon(kind === "error" ? "Error" : "Info"));
    item.appendChild(node("span", "", message));
    el("web-toast-host").appendChild(item);
    window.setTimeout(() => item.remove(), 4200);
  }

  async function api(path, options) {
    const opts = options || {};
    const headers = {};
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    if (opts.body) headers["Content-Type"] = "application/json";
    const response = await fetch(`/api/v1/user${path}`, {
      method: opts.method || "GET",
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
    if (response.status === 401 && state.token) {
      signOut(false);
      throw new Error("Your session has ended. Sign in again.");
    }
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(data.error || `Request failed (${response.status})`);
    }
    if (opts.raw) return response;
    return response.status === 204 ? null : response.json();
  }

  // ---- sign-in -------------------------------------------------------------

  function showSignIn() {
    if (el("web-signin")) return;
    const overlay = node("div", "mt-signedout");
    overlay.id = "web-signin";
    const panel = node("div", "mt-signedout__panel");
    panel.appendChild(icon("Mail"));
    panel.appendChild(node("h1", "", "Sign in to Rmail"));
    panel.appendChild(node("p", "", "Use your mailbox address and password."));
    const form = node("form", "web-signin");
    const address = node("input", "mt-input");
    address.type = "email";
    address.required = true;
    address.autocomplete = "username";
    address.placeholder = "Mailbox address";
    address.setAttribute("aria-label", "Mailbox address");
    const password = node("input", "mt-input");
    password.type = "password";
    password.required = true;
    password.autocomplete = "current-password";
    password.placeholder = "Password";
    password.setAttribute("aria-label", "Password");
    const submit = node("button", "mt-btn mt-btn--primary", "Sign in");
    submit.type = "submit";
    form.append(address, password, submit);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      submit.disabled = true;
      try {
        const session = await api("/session", {
          method: "POST",
          body: { login: address.value.trim(), password: password.value },
        });
        password.value = "";
        startSession(session.token, session.address);
      } catch (error) {
        toast(error.message, "error");
      } finally {
        submit.disabled = false;
      }
    });
    panel.appendChild(form);
    overlay.appendChild(panel);
    document.body.appendChild(overlay);
    address.focus();
  }

  function startSession(token, address) {
    state.token = token;
    state.address = address || "";
    storage("set", token);
    const overlay = el("web-signin");
    if (overlay) overlay.remove();
    el("web-me-name").textContent = state.address || "Signed in";
    el("web-search").disabled = false;
    el("web-unread-toggle").disabled = false;
    document.querySelector('.web-commandbar [data-action="compose"]').disabled = false;
    document.querySelector('[data-action="new-folder"]').disabled = false;
    el("web-list-empty").hidden = true;
    loadFolders().then(() => openFolder(state.folder));
  }

  async function signOut(revoke) {
    if (revoke && state.token) await api("/session", { method: "DELETE" }).catch(() => {});
    state.token = null;
    storage("clear");
    el("web-me-name").textContent = "Not signed in";
    el("web-nav").textContent = "";
    el("web-messages").textContent = "";
    clearReading();
    showSignIn();
  }

  // ---- folders -------------------------------------------------------------

  function folderLabel(name) {
    return name === "INBOX" ? "Inbox" : name;
  }

  async function loadFolders() {
    const data = await api("/mail/folders");
    state.folders = data.folders;
    const nav = el("web-nav");
    nav.textContent = "";
    for (const folder of data.folders) {
      const item = node("button", "web-nav__item");
      item.type = "button";
      item.dataset.folder = folder.name;
      if (folder.name === state.folder) item.classList.add("is-selected");
      if (folder.unread > 0) item.classList.add("is-unread");
      item.appendChild(icon(FOLDER_ICONS[folder.name.toLowerCase()] || "FabricFolder"));
      item.appendChild(node("span", "web-nav__name", folderLabel(folder.name)));
      if (folder.unread > 0) item.appendChild(node("span", "web-nav__count", String(folder.unread)));
      item.addEventListener("click", () => openFolder(folder.name));
      nav.appendChild(item);
    }
  }

  function findFolder(name) {
    return state.folders.find((f) => f.name.toLowerCase() === name.toLowerCase());
  }

  // ---- message list --------------------------------------------------------

  function initials(from) {
    const name = from.replace(/<[^>]*>/g, "").replace(/"/g, "").trim() || from;
    const parts = name.split(/\s+/).filter(Boolean);
    return ((parts[0] || "?")[0] + ((parts[1] || "")[0] || "")).toUpperCase();
  }

  function senderName(from) {
    const match = from.match(/^\s*"?([^"<]+?)"?\s*</);
    return (match ? match[1] : from).trim() || "(unknown sender)";
  }

  function shortDate(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "";
    const now = new Date();
    return date.toDateString() === now.toDateString()
      ? date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
      : date.toLocaleDateString();
  }

  async function openFolder(name) {
    state.folder = name;
    state.offset = 0;
    state.selected = null;
    clearReading();
    for (const item of el("web-nav").querySelectorAll(".web-nav__item")) {
      item.classList.toggle("is-selected", item.dataset.folder === name);
    }
    el("web-folder-title").textContent = folderLabel(name);
    await loadMessages();
  }

  async function loadMessages() {
    try {
      const data = await api(
        `/mail/messages?folder=${encodeURIComponent(state.folder)}&offset=${state.offset}&limit=${PAGE}`
      );
      state.messages = data.messages;
      state.total = data.total;
      renderList();
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function visibleMessages() {
    const query = el("web-search").value.trim().toLowerCase();
    return state.messages.filter((m) => {
      if (state.unreadOnly && m.seen) return false;
      if (!query) return true;
      return `${m.from} ${m.subject} ${m.to}`.toLowerCase().includes(query);
    });
  }

  function renderList() {
    const list = el("web-messages");
    list.textContent = "";
    el("web-folder-count").textContent = state.total ? String(state.total) : "";
    const shown = visibleMessages();
    for (const message of shown) {
      const row = node("div", "web-row");
      row.setAttribute("role", "option");
      row.tabIndex = -1;
      row.dataset.uid = String(message.uid);
      if (!message.seen) row.classList.add("is-unread");
      if (message.uid === state.selected) {
        row.classList.add("is-selected");
        row.setAttribute("aria-selected", "true");
      }
      row.appendChild(node("span", "mt-avatar web-row__avatar", initials(message.from)));
      const main = node("div", "web-row__main");
      const line1 = node("div", "web-row__line1");
      line1.appendChild(node("span", "web-row__sender", senderName(message.from)));
      const side = node("span", "web-row__side");
      const flags = node("span", "web-row__flags");
      if (message.attachments) flags.appendChild(Object.assign(icon("Attach"), { className: "ms-Icon ms-Icon--Attach is-attachment" }));
      if (message.flagged) flags.appendChild(icon("FlagSolid"));
      side.appendChild(flags);
      side.appendChild(node("span", "web-row__date", shortDate(message.date || message.internal_date)));
      line1.appendChild(side);
      main.appendChild(line1);
      main.appendChild(node("div", "web-row__subject", message.subject || "(no subject)"));
      row.appendChild(main);
      row.addEventListener("click", () => openMessage(message.uid));
      list.appendChild(row);
    }
    if (state.offset + PAGE < state.total) {
      const more = node("button", "mt-btn mt-btn--link", "Load more");
      more.type = "button";
      more.addEventListener("click", async () => {
        state.offset += PAGE;
        const data = await api(
          `/mail/messages?folder=${encodeURIComponent(state.folder)}&offset=${state.offset}&limit=${PAGE}`
        ).catch((error) => toast(error.message, "error"));
        if (data) {
          state.messages = state.messages.concat(data.messages);
          renderList();
        }
      });
      list.appendChild(more);
    }
    const empty = el("web-list-empty");
    empty.hidden = shown.length > 0;
    if (!empty.hidden) {
      empty.textContent = "";
      empty.appendChild(icon("Mail"));
      empty.appendChild(node("div", "mt-empty__title", "Nothing in this folder"));
    }
    setCommandsEnabled(state.selected !== null);
  }

  // ---- reading pane --------------------------------------------------------

  function clearReading() {
    current = null;
    const pane = el("web-reading");
    for (const child of Array.from(pane.children)) {
      if (child.id !== "web-reading-empty") child.remove();
    }
    const empty = el("web-reading-empty");
    empty.hidden = false;
    empty.textContent = "";
    empty.appendChild(icon("Mail"));
    empty.appendChild(node("div", "mt-empty__title", "Select an item to read"));
    pane.classList.remove("is-open");
    setCommandsEnabled(false);
  }

  async function openMessage(uid) {
    state.selected = uid;
    let data;
    try {
      data = await api(`/mail/message?folder=${encodeURIComponent(state.folder)}&uid=${uid}`);
    } catch (error) {
      toast(error.message, "error");
      return;
    }
    current = data;
    const listed = state.messages.find((m) => m.uid === uid);
    if (listed && !listed.seen) {
      listed.seen = true;
      loadFolders().catch(() => {});
    }
    renderList();
    const pane = el("web-reading");
    clearReading();
    el("web-reading-empty").hidden = true;
    pane.classList.add("is-open");
    setCommandsEnabled(true);

    const reading = node("article", "web-reading");
    const header = node("header", "web-reading__header");
    const subjectRow = node("div", "web-reading__subjectrow");
    subjectRow.appendChild(node("h2", "web-reading__subject", data.subject || "(no subject)"));
    header.appendChild(subjectRow);
    const senderRow = node("div", "web-reading__senderrow");
    senderRow.appendChild(node("span", "mt-avatar mt-avatar--lg", initials(data.from)));
    const sender = node("div", "web-reading__sender");
    sender.appendChild(node("div", "web-reading__from", data.from));
    sender.appendChild(node("div", "web-reading__to", `To: ${data.to}${data.cc ? `; Cc: ${data.cc}` : ""}`));
    sender.appendChild(node("div", "web-reading__date", data.date));
    senderRow.appendChild(sender);
    header.appendChild(senderRow);
    reading.appendChild(header);

    if (data.attachments.length) {
      const box = node("div", "web-attachments");
      for (const attachment of data.attachments) {
        const link = node("button", "web-attachment");
        link.type = "button";
        link.title = `Download ${attachment.name}`;
        link.appendChild(icon("Attach"));
        link.appendChild(node("span", "web-attachment__name", attachment.name));
        link.appendChild(node("span", "web-attachment__size", formatSize(attachment.size)));
        link.addEventListener("click", () => download(uid, attachment));
        box.appendChild(link);
      }
      reading.appendChild(box);
    }

    const content = node("div", "web-reading__content");
    if (data.text) {
      content.appendChild(node("div", "web-reading__text", data.text));
    } else if (data.html) {
      const frame = document.createElement("iframe");
      frame.className = "web-reading__frame";
      frame.setAttribute("sandbox", "");
      frame.setAttribute("referrerpolicy", "no-referrer");
      frame.title = "Message content";
      frame.srcdoc = data.html;
      content.appendChild(frame);
    } else {
      content.appendChild(node("div", "web-reading__text", "(This message has no text.)"));
    }
    reading.appendChild(content);
    pane.appendChild(reading);
  }

  function formatSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
    return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  }

  async function download(uid, attachment) {
    try {
      const response = await api(
        `/mail/attachment?folder=${encodeURIComponent(state.folder)}&uid=${uid}&index=${attachment.index}`,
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

  // ---- commands ------------------------------------------------------------

  const MESSAGE_COMMANDS = ["delete", "archive", "more-actions", "reply", "reply-all", "forward"];

  function setCommandsEnabled(enabled) {
    for (const action of MESSAGE_COMMANDS) {
      const button = document.querySelector(`.web-commandbar [data-action="${action}"]`);
      if (button) button.disabled = !enabled;
    }
  }

  async function act(path, body, done) {
    try {
      await api(path, { method: "POST", body });
      if (done) toast(done);
      state.selected = null;
      clearReading();
      await Promise.all([loadMessages(), loadFolders()]);
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function selection() {
    return state.selected === null ? [] : [state.selected];
  }

  function moveTo(target, done) {
    if (!findFolder(target)) {
      toast(`There is no ${target} folder.`, "error");
      return;
    }
    act("/mail/move", { folder: state.folder, uids: selection(), to: findFolder(target).name }, done);
  }

  async function setFlag(flag, on) {
    try {
      await api("/mail/flags", {
        method: "POST",
        body: { folder: state.folder, uids: selection(), add: on ? [flag] : [], remove: on ? [] : [flag] },
      });
      await Promise.all([loadMessages(), loadFolders()]);
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function closeMenus() {
    el("web-launcher").hidden = true;
    const menu = el("web-more-menu");
    if (menu) menu.remove();
  }

  function moreMenu(anchor) {
    closeMenus();
    const message = state.messages.find((m) => m.uid === state.selected);
    if (!message) return;
    const menu = node("div", "mt-flyout mt-flyout--context");
    menu.id = "web-more-menu";
    const entries = [
      [message.seen ? "Mark as unread" : "Mark as read", () => setFlag("\\Seen", !message.seen)],
      [message.flagged ? "Clear flag" : "Flag", () => setFlag("\\Flagged", !message.flagged)],
      [state.folder.toLowerCase() === "junk" ? "Not junk" : "Move to Junk", () =>
        state.folder.toLowerCase() === "junk" ? moveTo("INBOX", "Moved to Inbox.") : moveTo("Junk", "Moved to Junk.")],
    ];
    for (const folder of state.folders) {
      if (folder.name !== state.folder) {
        entries.push([`Move to ${folderLabel(folder.name)}`, () => moveTo(folder.name, `Moved to ${folderLabel(folder.name)}.`)]);
      }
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
    const rect = anchor.getBoundingClientRect();
    menu.style.position = "fixed";
    menu.style.top = `${rect.bottom + 4}px`;
    menu.style.left = `${Math.max(8, rect.left - 120)}px`;
    document.body.appendChild(menu);
  }

  document.addEventListener("click", (event) => {
    const target = event.target.closest("[data-action]");
    if (!target) {
      if (!event.target.closest("#web-more-menu, #web-launcher")) closeMenus();
      return;
    }
    const action = target.dataset.action;
    if (action === "app-launcher") {
      el("web-launcher").hidden = !el("web-launcher").hidden;
      return;
    }
    event.preventDefault();
    if (action === "more-actions") {
      moreMenu(target);
      return;
    }
    if (action === "list-options") {
      folderMenu(target);
      return;
    }
    closeMenus();
    if (action === "compose") openCompose("new");
    else if (action === "reply" || action === "reply-all" || action === "forward") openCompose(action);
    else if (action === "delete") act("/mail/delete", { folder: state.folder, uids: selection() }, "Deleted.");
    else if (action === "archive") moveTo("Archive", "Archived.");
    else if (action === "me") signOut(true);
    else if (action === "settings") openSettings();
    else if (action === "new-folder") newFolder();
    else if (action === "clear-search") {
      el("web-search").value = "";
      el("web-search-clear").hidden = true;
      renderList();
    } else if (action === "unavailable") toast(`${target.dataset.feature || "This app"} is not available yet.`);
    else toast("This is not available yet.");
  });

  el("web-search").addEventListener("input", () => {
    el("web-search-clear").hidden = !el("web-search").value;
    renderList();
  });

  el("web-unread-toggle").addEventListener("click", () => {
    state.unreadOnly = !state.unreadOnly;
    el("web-unread-toggle").setAttribute("aria-pressed", String(state.unreadOnly));
    renderList();
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeMenus();
    if (event.target.closest("input, textarea")) return;
    if (event.key === "Delete" && state.selected !== null) {
      act("/mail/delete", { folder: state.folder, uids: selection() }, "Deleted.");
    }
  });

  // ---- compose -------------------------------------------------------------

  let current = null; // the message open in the reading pane

  function addressesOf(value) {
    return (value || "")
      .split(/[,;]/)
      .map((part) => {
        const match = part.match(/<([^>]+)>/);
        return (match ? match[1] : part).trim();
      })
      .filter(Boolean);
  }

  function quote(message) {
    const lines = (message.text || "").split(/\r?\n/).map((line) => `> ${line}`);
    return `\n\nOn ${message.date}, ${message.from} wrote:\n${lines.join("\n")}`;
  }

  function prefixed(prefix, subject) {
    const clean = subject || "";
    return clean.toLowerCase().startsWith(prefix.toLowerCase()) ? clean : `${prefix} ${clean}`;
  }

  function openCompose(mode) {
    closeCompose();
    const draft = { to: "", cc: "", subject: "", text: "", inReplyTo: "", references: "" };
    if (current && mode !== "new") {
      if (mode === "forward") {
        draft.subject = prefixed("Fw:", current.subject);
        draft.text = `\n\n---------- Forwarded message ----------\nFrom: ${current.from}\nDate: ${current.date}\nSubject: ${current.subject}\nTo: ${current.to}\n\n${current.text || ""}`;
      } else {
        const own = state.address.toLowerCase();
        draft.to = addressesOf(current.reply_to || current.from).join(", ");
        if (mode === "reply-all") {
          draft.cc = addressesOf(`${current.to},${current.cc}`)
            .filter((a) => a.toLowerCase() !== own && !draft.to.toLowerCase().includes(a.toLowerCase()))
            .join(", ");
        }
        draft.subject = prefixed("Re:", current.subject);
        draft.text = quote(current);
        draft.inReplyTo = current.message_id || "";
        draft.references = current.message_id || "";
      }
    }

    const pane = node("section", "web-compose");
    pane.id = "web-compose";
    pane.setAttribute("aria-label", "New message");
    const head = node("header", "web-compose__head");
    head.appendChild(node("h2", "", mode === "new" ? "New message" : draft.subject));
    const headActions = node("div", "web-compose__headactions");
    const close = node("button", "web-compose__headbtn");
    close.type = "button";
    close.title = "Discard";
    close.setAttribute("aria-label", "Discard");
    close.appendChild(icon("ChromeClose"));
    close.addEventListener("click", closeCompose);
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
    const to = field("To", draft.to);
    const cc = field("Cc", draft.cc);
    const bcc = field("Bcc", "");
    const subject = field("Subject", draft.subject, " web-compose__input--subject");
    pane.appendChild(fields);

    const body = node("textarea", "web-compose__body");
    body.value = draft.text;
    body.setAttribute("aria-label", "Message body");
    pane.appendChild(body);

    const files = node("input");
    files.type = "file";
    files.multiple = true;
    files.hidden = true;
    const attachList = node("div", "web-attachments");
    files.addEventListener("change", () => {
      attachList.textContent = "";
      for (const file of files.files) {
        const chip = node("span", "web-attachment");
        chip.appendChild(icon("Attach"));
        chip.appendChild(node("span", "web-attachment__name", file.name));
        chip.appendChild(node("span", "web-attachment__size", formatSize(file.size)));
        attachList.appendChild(chip);
      }
    });
    pane.appendChild(attachList);

    const foot = node("footer", "web-compose__foot");
    const send = node("button", "web-send", "Send");
    send.type = "button";
    const attach = node("button", "mt-btn", "Attach");
    attach.type = "button";
    attach.addEventListener("click", () => files.click());
    const save = node("button", "mt-btn", "Save draft");
    save.type = "button";
    foot.append(send, attach, save, node("span", "web-compose__footspacer"), files);
    pane.appendChild(foot);

    async function payload() {
      const attachments = [];
      for (const file of files.files) {
        const data = await new Promise((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result).split(",")[1] || "");
          reader.onerror = () => reject(new Error(`Could not read ${file.name}`));
          reader.readAsDataURL(file);
        });
        attachments.push({ name: file.name, type: file.type || "application/octet-stream", data });
      }
      return {
        to: addressesOf(to.value),
        cc: addressesOf(cc.value),
        bcc: addressesOf(bcc.value),
        subject: subject.value,
        text: body.value,
        in_reply_to: draft.inReplyTo || null,
        references: draft.references || null,
        attachments,
      };
    }

    send.addEventListener("click", async () => {
      send.disabled = true;
      try {
        await api("/mail/send", { method: "POST", body: await payload() });
        if (current && (mode === "reply" || mode === "reply-all")) {
          await api("/mail/flags", {
            method: "POST",
            body: { folder: current.folder, uids: [current.uid], add: ["\\Answered"] },
          }).catch(() => {});
        }
        toast("Sent.");
        closeCompose();
        loadFolders().catch(() => {});
      } catch (error) {
        toast(error.message, "error");
      } finally {
        send.disabled = false;
      }
    });
    save.addEventListener("click", async () => {
      try {
        await api("/mail/draft", { method: "POST", body: await payload() });
        toast("Draft saved.");
        closeCompose();
        loadFolders().catch(() => {});
      } catch (error) {
        toast(error.message, "error");
      }
    });

    document.body.appendChild(pane);
    (draft.to ? body : to).focus();
  }

  function closeCompose() {
    const pane = el("web-compose");
    if (pane) pane.remove();
  }

  // ---- settings: out-of-office and inbox rules -------------------------------

  async function openSettings() {
    closeSettings();
    let data;
    try {
      data = await api("/mail/settings");
    } catch (error) {
      toast(error.message, "error");
      return;
    }
    const panel = node("aside", "web-settings");
    panel.id = "web-settings";
    panel.setAttribute("aria-label", "Settings");
    const head = node("header", "web-settings__head");
    head.appendChild(node("h2", "", "Settings"));
    const close = node("button", "mt-icon-btn");
    close.type = "button";
    close.title = "Close settings";
    close.setAttribute("aria-label", "Close settings");
    close.appendChild(icon("ChromeClose"));
    close.addEventListener("click", closeSettings);
    head.appendChild(close);
    panel.appendChild(head);
    const body = node("div", "web-settings__body");

    if (data.custom_script) {
      body.appendChild(
        node("p", "web-setting__hint", "Your mailbox has a filter script that was set up with another program. Saving here replaces it.")
      );
    }

    // Out of office
    const away = node("section", "web-settings__section");
    away.appendChild(node("h3", "", "Automatic replies"));
    const enabledRow = node("label", "web-setting");
    const enabled = node("input");
    enabled.type = "checkbox";
    enabled.checked = Boolean(data.vacation.enabled);
    enabledRow.append(enabled, node("span", "web-setting__label", " Send automatic replies"));
    away.appendChild(enabledRow);
    const subject = node("input", "mt-input");
    subject.placeholder = "Subject (optional)";
    subject.setAttribute("aria-label", "Reply subject");
    subject.value = data.vacation.subject || "";
    away.appendChild(subject);
    const message = node("textarea", "mt-textarea");
    message.rows = 6;
    message.placeholder = "I am out of the office until …";
    message.setAttribute("aria-label", "Reply message");
    message.value = data.vacation.message || "";
    away.appendChild(message);
    const daysRow = node("label", "web-setting");
    const days = node("input", "mt-input");
    days.type = "number";
    days.min = "1";
    days.max = "30";
    days.value = String(data.vacation.days || 7);
    daysRow.append(node("span", "web-setting__label", "Reply to the same sender at most every (days) "), days);
    away.appendChild(daysRow);
    away.appendChild(node("p", "web-setting__hint", "No reply goes to mailing lists, automatic mail or spam."));
    body.appendChild(away);

    // Inbox rules
    const rulesSection = node("section", "web-settings__section");
    rulesSection.appendChild(node("h3", "", "Inbox rules"));
    const list = node("div", "web-rules");
    const fieldOptions = [["from", "From contains"], ["to", "To or Cc contains"], ["subject", "Subject contains"]];
    const actionOptions = [["move", "Move to folder"], ["delete", "Delete"], ["forward", "Forward to"]];
    const select = (options, value) => {
      const element = node("select", "mt-select");
      for (const [key, label] of options) {
        const option = node("option", "", label);
        option.value = key;
        option.selected = key === value;
        element.appendChild(option);
      }
      return element;
    };
    const addRule = (rule) => {
      const row = node("div", "web-setting web-rule");
      const field = select(fieldOptions, rule.field || "from");
      const contains = node("input", "mt-input");
      contains.placeholder = "text";
      contains.value = rule.contains || "";
      contains.setAttribute("aria-label", "Text to look for");
      const action = select(actionOptions, rule.action || "move");
      const target = node("input", "mt-input");
      target.placeholder = "folder or address";
      target.value = rule.target || "";
      target.setAttribute("aria-label", "Folder or address");
      const remove = node("button", "mt-icon-btn");
      remove.type = "button";
      remove.title = "Remove rule";
      remove.setAttribute("aria-label", "Remove rule");
      remove.appendChild(icon("Delete"));
      remove.addEventListener("click", () => row.remove());
      row.append(field, contains, action, target, remove);
      row.read = () => ({ field: field.value, contains: contains.value.trim(), action: action.value, target: target.value.trim() });
      list.appendChild(row);
    };
    for (const rule of data.rules || []) addRule(rule);
    rulesSection.appendChild(list);
    const add = node("button", "mt-btn", "Add rule");
    add.type = "button";
    add.addEventListener("click", () => addRule({}));
    rulesSection.appendChild(add);
    rulesSection.appendChild(node("p", "web-setting__hint", "Rules run in order when mail arrives; the first move or delete that matches ends the list."));
    body.appendChild(rulesSection);

    const save = node("button", "mt-btn mt-btn--primary", "Save");
    save.type = "button";
    save.addEventListener("click", async () => {
      const payload = {
        vacation: { enabled: enabled.checked, subject: subject.value, message: message.value, days: Number(days.value) || 7 },
        rules: Array.from(list.children).map((row) => row.read()),
      };
      try {
        await api("/mail/settings", { method: "PUT", body: payload });
        toast("Settings saved.");
        closeSettings();
      } catch (error) {
        toast(error.message, "error");
      }
    });
    body.appendChild(save);
    panel.appendChild(body);
    document.body.appendChild(panel);
  }

  function closeSettings() {
    const panel = el("web-settings");
    if (panel) panel.remove();
  }

  // ---- folders: create, rename, delete ----------------------------------------

  function askText(title, value, confirmLabel, run) {
    const backdrop = node("div", "mt-dialog-backdrop");
    const dialog = node("div", "mt-dialog");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    const head = node("div", "mt-dialog__head");
    head.appendChild(node("h2", "mt-dialog__title", title));
    const body = node("div", "mt-dialog__body");
    const field = node("input", "mt-input");
    field.value = value || "";
    field.setAttribute("aria-label", title);
    body.appendChild(field);
    const foot = node("div", "mt-dialog__foot");
    const ok = node("button", "mt-btn mt-btn--primary", confirmLabel);
    ok.type = "button";
    const cancel = node("button", "mt-btn", "Cancel");
    cancel.type = "button";
    foot.append(ok, cancel);
    dialog.append(head, body, foot);
    backdrop.appendChild(dialog);
    const close = () => backdrop.remove();
    cancel.addEventListener("click", close);
    const submit = async () => {
      if (!field.value.trim()) return;
      if ((await run(field.value.trim())) !== false) close();
    };
    ok.addEventListener("click", submit);
    field.addEventListener("keydown", (event) => {
      if (event.key === "Enter") submit();
      if (event.key === "Escape") close();
    });
    el("web-dialog-host").appendChild(backdrop);
    field.focus();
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

  function newFolder() {
    askText("New folder", "", "Create", (name) => folderAction("/mail/folders", { name }, "Folder created."));
  }

  function folderMenu(anchor) {
    closeMenus();
    if (state.folder === "INBOX") {
      toast("The Inbox cannot be renamed or deleted.");
      return;
    }
    const menu = node("div", "mt-flyout mt-flyout--context");
    menu.id = "web-more-menu";
    const entries = [
      ["Rename folder", () =>
        askText("Rename folder", state.folder, "Rename", async (to) => {
          const ok = await folderAction("/mail/folders/rename", { from: state.folder, to }, "Folder renamed.");
          if (ok) openFolder(to);
          return ok;
        })],
      ["Delete folder", () =>
        askText(`Type the folder name to delete it and its messages`, "", "Delete", async (typed) => {
          if (typed !== state.folder) {
            toast("The name does not match.", "error");
            return false;
          }
          const ok = await folderAction("/mail/folders/delete", { name: state.folder }, "Folder deleted.");
          if (ok) openFolder("INBOX");
          return ok;
        })],
    ];
    for (const [label, run] of entries) {
      const item = node("button", "mt-flyout__item", label);
      item.type = "button";
      item.addEventListener("click", () => {
        closeMenus();
        run();
      });
      menu.appendChild(item);
    }
    const rect = anchor.getBoundingClientRect();
    menu.style.position = "fixed";
    menu.style.top = `${rect.bottom + 4}px`;
    menu.style.left = `${Math.max(8, rect.right - 180)}px`;
    document.body.appendChild(menu);
  }

  // ---- start ---------------------------------------------------------------

  // Organization name in the header (public branding endpoint).
  fetch("/api/v1/branding")
    .then((response) => (response.ok ? response.json() : null))
    .then((brand) => {
      if (brand && brand.name) {
        document.querySelector(".web-brand__name").textContent = brand.name;
        document.title = `Mail - ${brand.name}`;
      }
    })
    .catch(() => {});

  const saved = storage("get");
  if (saved) {
    state.token = saved;
    api("/mail/folders")
      .then(() => startSession(saved, ""))
      .catch(() => signOut(false));
  } else {
    showSignIn();
  }
})();
