// Rmail web client: contacts. An ES module; web.js loads every module, then starts them.
import { LOCALE, api, el, icon, localSetting, node, t, toast, userSetting } from "/assets/web-core.js";
import { download } from "/assets/web-reader.js";
import { dialog } from "/assets/web-folderadmin.js";
import { addOptions, labelled, loadContacts, showView } from "/assets/web-calendar.js";
import { writeTo } from "/assets/web-todo.js";
// ---- contacts (design #78: groups as tabs, list beside the details) ---------------

export const ctState = { group: "all", q: "", sort: localSetting("rmail.contacts.sort") || "first", selected: null, checked: new Set(), contacts: [] };
const ctExtraGroups = () => { try { return JSON.parse(userSetting("rmail.contacts.groups") || "[]"); } catch (_) { return []; } };
export const ctName = (c) => c.name || [c.first, c.last].filter(Boolean).join(" ") || c.org || c.email || t("(no name)");
const ctInitials = (c) => {
  const parts = [c.first, c.last].filter(Boolean);
  return (parts.length ? parts.map((p) => p[0]) : ctName(c).split(/\s+/).slice(0, 2).map((p) => p[0])).join("").toUpperCase();
};
const ctHue = (c) => { let h = 0; for (const ch of ctName(c)) h = (h * 31 + ch.charCodeAt(0)) >>> 0; return `hsl(${200 + (h % 60)} ${45 + (h % 20)}% ${38 + (h % 10)}%)`; };
const ctGroups = () => [...new Set([...ctState.contacts.flatMap((c) => c.groups || []), ...ctExtraGroups()])].sort((a, b) => a.localeCompare(b));
const ctKey = (c) => (ctState.sort === "last" ? `${c.last || ctName(c)} ${c.first}` : ctState.sort === "company" ? `${c.org || "~"} ${ctName(c)}` : `${c.first || ctName(c)} ${c.last}`).toLowerCase();
const ctLetter = (c) => {
  const ch = (ctState.sort === "company" ? c.org || "#" : ctKey(c)).trim().normalize("NFD")[0] || "#";
  return /[a-z]/i.test(ch) ? ch.toUpperCase() : "#";
};

function ctVisible() {
  const q = ctState.q.trim().toLowerCase();
  const digits = q.replace(/\D/g, "");
  const intl = digits.startsWith("0") ? `43${digits.slice(1)}` : digits;
  return ctState.contacts
    .filter((c) => ctState.group === "all" || (ctState.group === "fav" ? c.favorite : (c.groups || []).includes(ctState.group)))
    .filter((c) => !q
      || [ctName(c), c.org, c.title, c.address, c.note, ...(c.emails || []).map((e) => e.value), ...(c.groups || [])].join(" ").toLowerCase().includes(q)
      || (digits.length >= 3 && (c.phones || []).some((p) => { const d = p.value.replace(/\D/g, ""); return d.includes(digits) || d.includes(intl); })))
    .sort((a, b) => ctKey(a).localeCompare(ctKey(b), "de"));
}

export async function openPeople() {
  const view = showView("people");
  view.classList.add("web-ct");
  view.append(ctBar(), node("div", "web-ct__bulk"), node("div", "web-ct__tabs"));
  const main = node("div", "web-ct__main");
  const listPane = node("section", "web-ct__listpane");
  listPane.setAttribute("aria-label", t("Contacts"));
  listPane.append(node("div", "web-ct__listhead"), node("div", "web-ct__list"), node("nav", "web-ct__rail"));
  listPane.lastChild.setAttribute("aria-label", t("Jump to letter"));
  const detail = node("section", "web-ct__detail");
  detail.setAttribute("aria-live", "polite");
  main.append(listPane, detail);
  view.appendChild(main);
  await ctReload();
}

async function ctReload() {
  try {
    ctState.contacts = await loadContacts();
  } catch (error) {
    toast(error.message, "error");
  }
  if (ctState.selected && !ctState.contacts.some((c) => c.uid === ctState.selected)) ctState.selected = null;
  ctRender();
}

function ctButton(label, className, onClick, iconName, title) {
  const b = node("button", className, label);
  b.type = "button";
  if (iconName) b.prepend(icon(iconName));
  if (title) { b.title = title; b.setAttribute("aria-label", title); }
  b.addEventListener("click", onClick);
  return b;
}

function ctBar() {
  const bar = node("div", "web-ct__bar");
  const search = node("input", "mt-input web-ct__search");
  search.type = "search";
  search.id = "web-ct-search";
  search.placeholder = t("Search name, email, company or phone");
  search.setAttribute("aria-label", t("Search contacts"));
  search.value = ctState.q;
  search.addEventListener("input", () => { ctState.q = search.value; ctRender(); });
  const sort = node("select", "mt-input web-ct__sort");
  sort.setAttribute("aria-label", t("Sort"));
  addOptions(sort, [["first", t("Sort by first name")], ["last", t("Sort by last name")], ["company", t("Sort by company")]]);
  sort.value = ctState.sort;
  sort.addEventListener("change", () => { ctState.sort = sort.value; localSetting("rmail.contacts.sort", sort.value); ctRender(); });
  const importFile = node("input");
  importFile.type = "file";
  importFile.accept = ".vcf,text/vcard";
  importFile.hidden = true;
  importFile.addEventListener("change", async () => {
    const file = importFile.files[0];
    importFile.value = "";
    if (!file) return;
    if (file.size > 4 * 1024 * 1024) return toast(t("The file is larger than 4 MB."), "error");
    try {
      const result = await api("/contacts/import", { method: "POST", body: { vcf: await file.text() } });
      toast(result.skipped ? t("Imported {count} contact(s), skipped {skipped}.", { count: result.imported, skipped: result.skipped }) : t("Imported {count} contact(s).", { count: result.imported }));
      ctReload();
    } catch (error) {
      toast(error.message, "error");
    }
  });
  bar.append(
    ctButton(t("New contact"), "mt-btn mt-btn--primary", () => ctEditor(null), "Add"),
    search,
    node("span", "web-ct__spacer"),
    sort,
    ctButton(t("Import"), "mt-btn", () => importFile.click(), "Upload"),
    ctButton(t("Export"), "mt-btn", ctExport, "Download"),
    ctButton("", "mt-icon-btn", () => showView("mail"), "Mail", t("Back to mail")),
    importFile,
  );
  return bar;
}

function ctExport() {
  const group = ctState.group;
  if (group === "fav") return ctDownload(ctState.contacts.filter((c) => c.favorite), "favorites.vcf");
  download(null, { name: group === "all" ? "contacts.vcf" : `${group}.vcf` }, `/contacts/export${group === "all" ? "" : `?group=${encodeURIComponent(group)}`}`);
}

// A vCard of the fields shown here, for single contacts and selections.
function ctVcard(list) {
  const e = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/\r\n|\r|\n/g, "\\n").replace(/,/g, "\\,").replace(/;/g, "\\;");
  const lineSafe = (s) => String(s || "").replace(/[\r\n]/g, "");
  const tel = { Mobile: "CELL", Home: "HOME,VOICE", Work: "WORK,VOICE", Fax: "FAX" };
  return list.map((c) => [
    "BEGIN:VCARD", "VERSION:3.0", `N:${e(c.last)};${e(c.first)};;;`, `FN:${e(ctName(c))}`,
    c.org && `ORG:${e(c.org)}`, c.title && `TITLE:${e(c.title)}`,
    ...(c.emails || []).map((m) => `EMAIL;TYPE=INTERNET${m.type === "Work" ? ",WORK" : m.type === "Home" ? ",HOME" : ""}:${lineSafe(m.value)}`),
    ...(c.phones || []).map((p) => `TEL;TYPE=${tel[p.type] || "VOICE"}:${lineSafe(p.value)}`),
    c.address && `ADR;TYPE=HOME:;;${e(c.address)};;;;`, c.birthday && `BDAY:${lineSafe(c.birthday)}`, c.note && `NOTE:${e(c.note)}`,
    (c.groups || []).length && `CATEGORIES:${c.groups.map(e).join(",")}`, "END:VCARD",
  ].filter(Boolean).join("\r\n")).join("\r\n") + "\r\n";
}

function ctDownload(list, name) {
  const url = URL.createObjectURL(new Blob([ctVcard(list)], { type: "text/vcard" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function ctAvatar(c, large) {
  const av = node("span", large ? "web-ct__av web-ct__av--lg" : "web-ct__av", ctInitials(c));
  av.style.setProperty("--avc", ctHue(c));
  av.setAttribute("aria-hidden", "true");
  return av;
}

function ctStar(c) {
  const star = ctButton("", c.favorite ? "web-ct__star is-on" : "web-ct__star", (event) => { event.stopPropagation(); ctSave(c, { favorite: !c.favorite }, c.favorite ? t("{name} removed from favorites.", { name: ctName(c) }) : t("{name} added to favorites.", { name: ctName(c) })); }, c.favorite ? "FavoriteStarFill" : "FavoriteStar", c.favorite ? t("Remove from favorites") : t("Add to favorites"));
  return star;
}

async function ctSave(c, change, message) {
  try {
    await api(`/contacts/${encodeURIComponent(c.uid)}`, { method: "PUT", body: change });
    if (message) toast(message);
  } catch (error) {
    toast(error.message, "error");
  }
  ctReload();
}

function ctRender() {
  const view = el("web-view");
  if (!view || !view.classList.contains("web-ct")) return;
  const list = ctVisible();
  const groups = ctGroups();
  const count = (g) => (g === "all" ? ctState.contacts.length : g === "fav" ? ctState.contacts.filter((c) => c.favorite).length : ctState.contacts.filter((c) => (c.groups || []).includes(g)).length);
  if (ctState.group !== "all" && ctState.group !== "fav" && !groups.includes(ctState.group)) ctState.group = "all";

  // Tabs: all, favorites, groups, new group. Drop a contact on a tab to add it.
  const tabs = view.querySelector(".web-ct__tabs");
  tabs.textContent = "";
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", t("Groups"));
  for (const [value, label] of [["all", t("All contacts")], ["fav", t("Favorites")], ...groups.map((g) => [g, g])]) {
    const tab = ctButton(label, "web-ct__tab", () => { ctState.group = value; ctState.checked.clear(); ctRender(); });
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-selected", String(ctState.group === value));
    tab.appendChild(node("small", "", String(count(value))));
    tab.dataset.group = value;
    tabs.appendChild(tab);
  }
  tabs.appendChild(ctButton("", "web-ct__tab web-ct__tab--add", ctNewGroup, "Add", t("New group")));

  // Bulk actions apply only to currently visible ticked contacts.
  const picked = list.filter((c) => ctState.checked.has(c.uid));
  const bulk = view.querySelector(".web-ct__bulk");
  bulk.textContent = "";
  bulk.hidden = !picked.length;
  if (picked.length) {
    const toGroup = node("select", "mt-input");
    toGroup.setAttribute("aria-label", t("Add the selected contacts to a group"));
    addOptions(toGroup, [["", t("Add to group…")], ...groups.map((g) => [g, g])]);
    toGroup.addEventListener("change", async () => {
      const g = toGroup.value;
      if (!g) return;
      const targets = picked.filter((c) => !(c.groups || []).includes(g));
      const results = await Promise.allSettled(targets.map((c) => api(`/contacts/${encodeURIComponent(c.uid)}`, { method: "PUT", body: { groups: [...(c.groups || []), g] } })));
      const ok = results.filter((r) => r.status === "fulfilled").length;
      const failed = results.length - ok;
      if (failed) toast(results.find((r) => r.status === "rejected").reason?.message || t("Request failed"), "error");
      if (ok) toast(t("{count} added to {group}.", { count: ok, group: g }));
      ctReload();
    });
    const remove = ctButton(t("Delete"), "mt-btn", async () => {
      if (!remove.dataset.sure) { remove.dataset.sure = "1"; remove.textContent = picked.length === 1 ? t("Delete 1 contact?") : t("Delete {count} contacts?", { count: picked.length }); remove.classList.add("mt-btn--danger"); return; }
      const results = await Promise.allSettled(picked.map((c) => api(`/contacts/${encodeURIComponent(c.uid)}`, { method: "DELETE" })));
      const ok = results.filter((r) => r.status === "fulfilled").length;
      const failed = results.length - ok;
      ctState.checked.clear();
      if (failed) toast(results.find((r) => r.status === "rejected").reason?.message || t("Request failed"), "error");
      if (ok) toast(ok === 1 ? t("1 contact deleted.") : t("{count} contacts deleted.", { count: ok }));
      ctReload();
    }, "Delete");
    bulk.append(
      node("strong", "", t("{count} selected", { count: picked.length })), toGroup,
      ctButton(t("Favorite"), "mt-btn", async () => {
        const targets = picked.filter((c) => !c.favorite);
        const results = await Promise.allSettled(targets.map((c) => api(`/contacts/${encodeURIComponent(c.uid)}`, { method: "PUT", body: { favorite: true } })));
        const failed = results.find((r) => r.status === "rejected");
        if (failed) toast(failed.reason?.message || t("Request failed"), "error");
        ctReload();
      }, "FavoriteStar"),
      ctButton(t("Email"), "mt-btn", () => { const to = picked.map((c) => c.email).filter(Boolean); if (to.length) writeTo(to); else toast(t("None of them has an email address."), "error"); }, "Mail"),
      ctButton(t("Export"), "mt-btn", () => ctDownload(picked, "contacts.vcf"), "Download"),
      remove,
      node("span", "web-ct__spacer"),
      ctButton(t("Clear selection"), "mt-btn mt-btn--link", () => { ctState.checked.clear(); ctRender(); }),
    );
  }

  // List with letter headings, checkboxes and favorite stars.
  const head = view.querySelector(".web-ct__listhead");
  head.textContent = "";
  const all = node("input");
  all.type = "checkbox";
  all.checked = list.length > 0 && list.every((c) => ctState.checked.has(c.uid));
  all.setAttribute("aria-label", t("Select all shown"));
  all.addEventListener("change", () => { list.forEach((c) => (all.checked ? ctState.checked.add(c.uid) : ctState.checked.delete(c.uid))); ctRender(); });
  const allLabel = node("label", "web-ct__checkall");
  allLabel.append(all, node("span", "", list.length === 1 ? t("1 contact") : t("{count} contacts", { count: list.length })));
  head.appendChild(allLabel);
  const box = view.querySelector(".web-ct__list");
  const keepScroll = box.scrollTop;
  box.textContent = "";
  box.setAttribute("role", "listbox");
  box.setAttribute("aria-label", t("Contacts"));
  const present = new Set();
  let last = null;
  for (const c of list) {
    const letter = ctLetter(c);
    if (letter !== last && !ctState.q) {
      const h = node("div", "web-ct__letter", letter);
      h.id = `web-ct-L-${letter}`;
      box.appendChild(h);
      present.add(letter);
      last = letter;
    }
    const row = node("div", "web-ct__row");
    row.setAttribute("role", "option");
    row.setAttribute("aria-selected", String(ctState.selected === c.uid));
    row.tabIndex = 0;
    row.draggable = true;
    row.dataset.uid = c.uid;
    const check = node("input");
    check.type = "checkbox";
    check.checked = ctState.checked.has(c.uid);
    check.setAttribute("aria-label", t("Select {name}", { name: ctName(c) }));
    check.addEventListener("click", (event) => event.stopPropagation());
    check.addEventListener("change", () => { if (check.checked) ctState.checked.add(c.uid); else ctState.checked.delete(c.uid); ctRender(); });
    const who = node("span", "web-ct__who");
    who.append(node("b", "", ctName(c)), node("small", "", [c.org, c.email].filter(Boolean).join(" · ") || c.phone || ""));
    row.append(check, ctAvatar(c), who, ctStar(c));
    row.addEventListener("click", () => { ctState.selected = c.uid; ctRender(); });
    row.addEventListener("keydown", (event) => { if (event.key === "Enter") { ctState.selected = c.uid; ctRender(); } });
    box.appendChild(row);
  }
  if (!list.length) {
    const empty = node("div", "web-ct__empty");
    empty.append(icon("People"), node("p", "", ctState.q ? t("No contact matches “{text}”.", { text: ctState.q }) : ctState.group === "all" ? t("No contacts yet.") : t("No contacts in this group yet. Drag a contact onto the tab, or tick contacts and use Add to group.")));
    empty.appendChild(ctButton(t("New contact"), "mt-btn mt-btn--primary", () => ctEditor(null), "Add"));
    box.appendChild(empty);
  }
  box.scrollTop = keepScroll;
  const rail = view.querySelector(".web-ct__rail");
  rail.textContent = "";
  if (!ctState.q && list.length > 8) {
    for (const letter of "ABCDEFGHIJKLMNOPQRSTUVWXYZ#") {
      const jump = ctButton(letter, "", () => el(`web-ct-L-${letter}`)?.scrollIntoView({ block: "start" }));
      jump.setAttribute("aria-label", t("Jump to {letter}", { letter }));
      jump.textContent = letter;
      jump.disabled = !present.has(letter);
      rail.appendChild(jump);
    }
  }

  const selected = ctState.contacts.find((c) => c.uid === ctState.selected);
  view.classList.toggle("has-selection", Boolean(selected));
  const detail = view.querySelector(".web-ct__detail");
  detail.textContent = "";
  detail.appendChild(selected ? ctDetail(selected) : ctNothing());
}

function ctNothing() {
  const empty = node("div", "web-ct__empty");
  empty.append(icon("People"), node("p", "", ctState.contacts.length ? t("Select a contact to see the details.") : t("Your contacts appear here.")));
  empty.appendChild(node("p", "web-setting__hint", t("Phones and mail apps sync these contacts with CardDAV at {url} (mailbox address and password).", { url: `${window.location.origin}/dav/` })));
  return empty;
}

function ctDetail(c) {
  const box = node("div", "web-ct__card");
  const head = node("div", "web-ct__dhead");
  const titleBox = node("div", "web-ct__dtitle");
  titleBox.append(node("h2", "", ctName(c)), node("p", "", [c.title, c.org].filter(Boolean).join(" · ")));
  const actions = node("div", "web-ct__dacts");
  if (c.email) actions.appendChild(ctButton(t("Email"), "mt-btn mt-btn--primary", () => writeTo([c.email]), "Mail"));
  if (c.phone) {
    const call = node("a", "mt-btn", t("Call"));
    call.href = `tel:${c.phone.replace(/[^\d+]/g, "")}`;
    call.prepend(icon("Phone"));
    actions.appendChild(call);
  }
  const remove = ctButton(t("Delete"), "mt-btn", async () => {
    if (!remove.dataset.sure) { remove.dataset.sure = "1"; remove.textContent = t("Delete {name}?", { name: ctName(c) }); remove.classList.add("mt-btn--danger"); return; }
    try {
      await api(`/contacts/${encodeURIComponent(c.uid)}`, { method: "DELETE" });
      toast(t("{name} deleted.", { name: ctName(c) }));
      ctState.selected = null;
    } catch (error) {
      toast(error.message, "error");
    }
    ctReload();
  }, "Delete");
  actions.append(
    ctButton(t("Edit"), "mt-btn", () => ctEditor(c), "Edit"),
    ctButton(c.favorite ? t("Favorite") : t("Add to favorites"), "mt-btn", () => ctSave(c, { favorite: !c.favorite }), c.favorite ? "FavoriteStarFill" : "FavoriteStar"),
    ctButton("vCard", "mt-btn", () => ctDownload([c], `${ctName(c).replace(/[^\w.-]+/g, "_")}.vcf`), "Download"),
    remove,
  );
  titleBox.appendChild(actions);
  const back = ctButton("", "mt-icon-btn web-ct__back", () => { ctState.selected = null; ctRender(); }, "ChevronLeft", t("Back to the list"));
  head.append(back, ctAvatar(c, true), titleBox);
  box.appendChild(head);
  const cards = node("div", "web-ct__dbody");
  const section = (title, rows) => {
    const card = node("div", "web-ct__section");
    card.appendChild(node("h3", "", title));
    const kv = node("dl", "web-ct__kv");
    for (const [label, value, href] of rows) {
      kv.appendChild(node("dt", "", label));
      const dd = node("dd");
      if (href && value) {
        const a = node("a", "", value);
        a.href = href;
        if (href.startsWith("#")) a.addEventListener("click", (event) => { event.preventDefault(); writeTo([value]); });
        dd.appendChild(a);
      } else dd.textContent = value || "—";
      kv.appendChild(dd);
    }
    card.appendChild(kv);
    return card;
  };
  const contactRows = [
    ...(c.emails || []).map((m) => [m.type ? t("{type} email", { type: t(m.type) }) : t("Email"), m.value, "#mail"]),
    ...(c.phones || []).map((p) => [t(p.type || "Phone"), p.value, `tel:${p.value.replace(/[^\d+]/g, "")}`]),
  ];
  cards.appendChild(section(t("Contact"), contactRows.length ? contactRows : [[t("Email"), ""]]));
  cards.appendChild(section(t("Work"), [[t("Company"), c.org], [t("Job title"), c.title]]));
  const birthday = c.birthday ? new Date(`${c.birthday}T00:00:00`).toLocaleDateString(LOCALE, { day: "numeric", month: "long", year: "numeric" }) : "";
  cards.appendChild(section(t("Personal"), [[t("Address"), c.address], [t("Birthday"), birthday]]));
  const groupCard = node("div", "web-ct__section");
  groupCard.appendChild(node("h3", "", t("Groups")));
  const tags = node("div", "web-ct__tags");
  for (const g of c.groups || []) tags.appendChild(node("span", "web-ct__tag", g));
  if (!(c.groups || []).length) tags.appendChild(node("p", "web-setting__hint", t("Not in a group. Drag the contact onto a group tab, or use Edit.")));
  groupCard.appendChild(tags);
  cards.appendChild(groupCard);
  if (c.note) {
    const note = node("div", "web-ct__section web-ct__section--wide");
    note.append(node("h3", "", t("Notes")), node("p", "web-ct__note", c.note));
    cards.appendChild(note);
  }
  box.appendChild(cards);
  return box;
}

function ctNewGroup() {
  const field = node("input", "mt-input");
  field.maxLength = 60;
  field.placeholder = t("For example: Neighbours");
  dialog(t("New group"), field, t("Create"), () => {
    const name = field.value.trim().replace(/,/g, " ");
    if (!name) return false;
    if (ctGroups().some((g) => g.toLowerCase() === name.toLowerCase())) {
      ctState.group = ctGroups().find((g) => g.toLowerCase() === name.toLowerCase());
    } else {
      // A group exists on the server once a contact is in it; until then this browser keeps it.
      userSetting("rmail.contacts.groups", JSON.stringify([...ctExtraGroups(), name]));
      ctState.group = name;
      toast(t("Group “{name}” created. Drag contacts onto its tab or tick them and use Add to group.", { name }));
    }
    ctRender();
    return true;
  });
}

// New contact (c null) or edit; only changed fields are sent on edit.
function ctEditor(c) {
  const isNew = !c;
  const data = c
    ? { first: c.first || "", last: c.last || "", org: c.org || "", title: c.title || "", emails: (c.emails || []).map((e) => ({ ...e })), phones: (c.phones || []).map((p) => ({ ...p })), address: c.address || "", birthday: c.birthday || "", note: c.note || "", favorite: Boolean(c.favorite), groups: [...(c.groups || [])] }
    : { first: "", last: "", org: "", title: "", emails: [{ type: "Work", value: "" }], phones: [{ type: "Mobile", value: "" }], address: "", birthday: "", note: "", favorite: ctState.group === "fav", groups: ctState.group !== "all" && ctState.group !== "fav" ? [ctState.group] : [] };
  if (c && !c.first && !c.last && c.name) data.last = c.name;
  const original = JSON.stringify(data);
  const backdrop = node("div", "mt-dialog-backdrop");
  const form = node("form", "mt-dialog web-ct__editor");
  form.setAttribute("role", "dialog");
  form.setAttribute("aria-modal", "true");
  form.noValidate = true;
  const head = node("div", "mt-dialog__head");
  head.appendChild(node("h2", "mt-dialog__title", isNew ? t("New contact") : t("Edit contact")));
  form.appendChild(head);
  const body = node("div", "mt-dialog__body web-ct__form");
  const text = (label, key, type, placeholder) => {
    const input = node("input", "mt-input");
    input.type = type || "text";
    input.value = data[key];
    if (placeholder) input.placeholder = placeholder;
    input.addEventListener("input", () => { data[key] = input.value; });
    body.appendChild(labelled(label, input));
    return input;
  };
  const first = text(t("First name") + " ", "first");
  text(t("Last name") + " ", "last");
  text(t("Company") + " ", "org");
  text(t("Job title") + " ", "title");
  const multi = (label, key, types, kind) => {
    const wrap = node("div", "web-ct__multi");
    const draw = () => {
      wrap.textContent = "";
      data[key].forEach((item, index) => {
        const row = node("div", "web-ct__multirow");
        const type = node("select", "mt-input");
        type.setAttribute("aria-label", t("{field} type", { field: label }));
        addOptions(type, types.map((name) => [name, t(name)]));
        type.value = types.includes(item.type) ? item.type : types[types.length - 1];
        item.type = type.value;
        type.addEventListener("change", () => { item.type = type.value; });
        const value = node("input", "mt-input");
        value.type = kind;
        value.value = item.value;
        value.placeholder = kind === "email" ? "name@example.org" : "+43 …";
        value.setAttribute("aria-label", `${label} ${index + 1}`);
        value.addEventListener("input", () => { item.value = value.value; });
        row.append(type, value, ctButton("", "mt-icon-btn", () => { data[key].splice(index, 1); draw(); }, "Close", t("Remove")));
        wrap.appendChild(row);
      });
      wrap.appendChild(ctButton(kind === "email" ? t("Add email") : t("Add phone"), "mt-btn mt-btn--link", () => { data[key].push({ type: types[0], value: "" }); draw(); wrap.querySelectorAll("input")[data[key].length - 1]?.focus(); }, "Add"));
    };
    draw();
    body.appendChild(labelled(`${label} `, wrap));
  };
  multi(t("Email"), "emails", ["Work", "Home", "Other"], "email");
  multi(t("Phone"), "phones", ["Mobile", "Work", "Home", "Fax", "Other"], "tel");
  text(t("Address") + " ", "address", "text", t("Street, postcode, city"));
  text(t("Birthday") + " ", "birthday", "date");
  const groupsBox = node("div", "web-ct__checks");
  const groupNames = [...new Set([...ctGroups(), ...data.groups])];
  for (const g of groupNames) {
    const label = node("label");
    const box = node("input");
    box.type = "checkbox";
    box.checked = data.groups.includes(g);
    box.addEventListener("change", () => { data.groups = box.checked ? [...data.groups, g] : data.groups.filter((x) => x !== g); });
    label.append(box, node("span", "", g));
    groupsBox.appendChild(label);
  }
  const favLabel = node("label");
  const fav = node("input");
  fav.type = "checkbox";
  fav.checked = data.favorite;
  fav.addEventListener("change", () => { data.favorite = fav.checked; });
  favLabel.append(fav, node("span", "", t("Favorite")));
  groupsBox.appendChild(favLabel);
  body.appendChild(labelled(t("Groups") + " ", groupsBox));
  const note = node("textarea", "mt-textarea");
  note.rows = 4;
  note.value = data.note;
  note.addEventListener("input", () => { data.note = note.value; });
  body.appendChild(labelled(t("Notes") + " ", note));
  const problem = node("p", "web-cal__problem");
  problem.setAttribute("role", "alert");
  body.appendChild(problem);
  form.appendChild(body);
  const foot = node("div", "mt-dialog__foot");
  const cancel = ctButton(t("Cancel"), "mt-btn", () => backdrop.remove());
  const save = node("button", "mt-btn mt-btn--primary", t("Save"));
  save.type = "submit";
  foot.append(cancel, save);
  form.appendChild(foot);
  backdrop.appendChild(form);
  backdrop.addEventListener("keydown", (event) => { if (event.key === "Escape") backdrop.remove(); });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const clean = { ...data, emails: data.emails.map((m) => ({ type: m.type, value: m.value.trim() })).filter((m) => m.value), phones: data.phones.map((p) => ({ type: p.type, value: p.value.trim() })).filter((p) => p.value) };
    for (const k of ["first", "last", "org", "title", "address", "birthday"]) clean[k] = clean[k].trim();
    if (!clean.first && !clean.last && !clean.org && !clean.emails.length) { problem.textContent = t("Enter at least a name, a company or an email address."); first.focus(); return; }
    const bad = clean.emails.find((m) => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(m.value));
    if (bad) { problem.textContent = t("“{address}” is not an email address. Check it or remove the line.", { address: bad.value }); return; }
    const before = JSON.parse(original);
    const body = isNew ? clean : Object.fromEntries(Object.entries(clean).filter(([k, v]) => JSON.stringify(v) !== JSON.stringify(before[k])));
    if (!isNew && !Object.keys(body).length) return backdrop.remove();
    save.disabled = true;
    try {
      if (isNew) {
        const created = await api("/contacts", { method: "POST", body });
        ctState.selected = created.uid;
      } else {
        await api(`/contacts/${encodeURIComponent(c.uid)}`, { method: "PUT", body });
      }
      const twin = ctState.contacts.find((x) => x.uid !== c?.uid && clean.emails.some((m) => (x.emails || []).some((n) => n.value.toLowerCase() === m.value.toLowerCase())));
      toast(twin ? t("Saved. {name} has the same email address.", { name: ctName(twin) }) : isNew ? t("Contact added.") : t("Saved."));
      backdrop.remove();
      ctReload();
    } catch (error) {
      problem.textContent = error.message;
      save.disabled = false;
    }
  });
  el("web-dialog-host").appendChild(backdrop);
  first.focus();
}

// Side effects, run once by web.js after every module has loaded.
export function boot() {
  // Drag a contact onto a group tab (or Favorites) to add it there.
  document.addEventListener("dragstart", (event) => {
    const row = event.target.closest?.(".web-ct__row");
    if (row) { event.dataTransfer.setData("text/plain", row.dataset.uid); event.dataTransfer.effectAllowed = "copy"; }
  });
  document.addEventListener("dragover", (event) => {
    const tab = event.target.closest?.(".web-ct__tab[data-group]");
    if (!tab || tab.dataset.group === "all") return;
    event.preventDefault();
    tab.classList.add("is-drop");
  });
  document.addEventListener("dragleave", (event) => event.target.closest?.(".web-ct__tab")?.classList.remove("is-drop"));
  document.addEventListener("drop", (event) => {
    const tab = event.target.closest?.(".web-ct__tab[data-group]");
    if (!tab || tab.dataset.group === "all") return;
    event.preventDefault();
    tab.classList.remove("is-drop");
    const c = ctState.contacts.find((x) => x.uid === event.dataTransfer.getData("text/plain"));
    if (!c) return;
    const g = tab.dataset.group;
    if (g === "fav") return c.favorite ? null : ctSave(c, { favorite: true }, t("{name} added to favorites.", { name: ctName(c) }));
    if (!(c.groups || []).includes(g)) ctSave(c, { groups: [...(c.groups || []), g] }, t("{name} added to {group}.", { name: ctName(c), group: g }));
  });
  document.addEventListener("keydown", (event) => {
    const view = el("web-view");
    if (!view || !view.classList.contains("web-ct") || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.target.closest("input, textarea, select, [contenteditable]") || document.querySelector(".mt-dialog-backdrop")) return;
    const list = ctVisible();
    const index = list.findIndex((c) => c.uid === ctState.selected);
    if (event.key === "/") { event.preventDefault(); el("web-ct-search").focus(); }
    else if (event.key === "n") { event.preventDefault(); ctEditor(null); }
    else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const next = list[Math.max(0, Math.min(list.length - 1, index + (event.key === "ArrowDown" ? 1 : -1)))];
      if (next) { ctState.selected = next.uid; ctRender(); view.querySelector(`.web-ct__row[data-uid="${CSS.escape(next.uid)}"]`)?.scrollIntoView({ block: "nearest" }); }
    }
  });
}
