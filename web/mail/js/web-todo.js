// Rmail web client: todo. An ES module; web.js loads every module, then starts them.
import { LOCALE, api, el, i18n, icon, node, t, toast, userSetting } from "/assets/web-core.js";
import { TASK_MAIL, openLinkedMessage } from "/assets/web-reader.js";
import { openCompose } from "/assets/web-compose.js";
import { dialog } from "/assets/web-folderadmin.js";
import { addOptions, showView, wallTime } from "/assets/web-calendar.js";
import { noteTaskReminders } from "/assets/web-shell.js";
// ---- To Do (design #7: lists on the left, a board of due-date columns) ----------

const TD_COLORS = ["#0b6bcb", "#0f8a7e", "#c2410c", "#a21caf", "#4d7c0f", "#b45309", "#0e7490"];
// `t` is often a task in the To Do code, so its text goes through i18n.t.
const TD_SMART = [["myday", i18n.t("My Day"), "Clock"], ["important", i18n.t("Important"), "FavoriteStar"], ["planned", i18n.t("Planned"), "Calendar"], ["all", i18n.t("All"), "CheckList"], ["completed", i18n.t("Completed"), "CheckMark"]];
const TD_BUCKETS = [["over", i18n.t("Overdue")], ["today", i18n.t("Today")], ["tomorrow", i18n.t("Tomorrow")], ["week", i18n.t("This week")], ["later", i18n.t("Later")], ["none", i18n.t("No date")]];
const TD_BUCKET_DAYS = { today: 0, tomorrow: 1, week: 4, later: 14, none: null };
const TD_REPEAT = [["none", i18n.t("Doesn't repeat")], ["daily", i18n.t("Daily")], ["weekdays", i18n.t("Weekdays")], ["weekly", i18n.t("Weekly")], ["monthly", i18n.t("Monthly")], ["yearly", i18n.t("Yearly")]];
export const tdState = { list: "myday", q: "", sort: "custom", showDone: false, selected: null, tasks: [], addDue: "", addImportant: false };
const tdDay = (offset = 0) => { const d = new Date(); d.setDate(d.getDate() + offset); return wallTime(d).slice(0, 10); };
const tdDays = (day) => Math.round((new Date(`${day}T00:00:00`) - new Date(`${tdDay()}T00:00:00`)) / 86400000);
const tdDueText = (day) => {
  const n = tdDays(day);
  if (n === 0) return i18n.t("Today");
  if (n === 1) return i18n.t("Tomorrow");
  if (n === -1) return i18n.t("Yesterday");
  const d = new Date(`${day}T00:00:00`);
  return d.toLocaleDateString(LOCALE, { weekday: n > 1 && n < 7 ? "short" : undefined, day: "numeric", month: "short", year: d.getFullYear() !== new Date().getFullYear() ? "numeric" : undefined });
};
// Inside a sentence: "today", but a date keeps its capitals ("3. Dez.").
export const tdDueInline = (day) => (Math.abs(tdDays(day)) <= 1 ? tdDueText(day).toLowerCase() : tdDueText(day));
const tdExtraLists = () => { try { return JSON.parse(userSetting("rmail.todo.lists") || "[]"); } catch (_) { return []; } };
const tdLists = () => [...new Set([...tdState.tasks.map((t) => t.list).filter(Boolean), ...tdExtraLists()])].sort((a, b) => a.localeCompare(b));
const tdColor = (list) => { if (!list) return TD_COLORS[0]; let h = 0; for (const ch of list) h = (h * 31 + ch.charCodeAt(0)) >>> 0; return TD_COLORS[1 + (h % (TD_COLORS.length - 1))]; };
const tdListName = (list) => list || i18n.t("Tasks");
const tdMyDay = (t) => t.my_day === tdDay() || t.due === tdDay();
const tdFind = (uid) => tdState.tasks.find((t) => t.uid === uid);
// Reminders travel as UTC ("…Z") so the server can mail them on time; shown in local time.
const tdRemHm = (t) => (t.reminder ? wallTime(new Date(t.reminder)).slice(11, 16) : "");
const tdRemAt = (day, hm) => `${new Date(`${day}T${hm}`).toISOString().slice(0, 16)}Z`;

function tdIn(t, list) {
  if (list === "myday") return tdMyDay(t);
  if (list === "important") return t.important;
  if (list === "planned") return Boolean(t.due);
  if (list === "all") return true;
  if (list === "completed") return t.completed;
  if (list === "tasks") return !t.list;
  return t.list === list;
}
const tdCount = (list) => tdState.tasks.filter((t) => tdIn(t, list) && (list === "completed" || !t.completed)).length;
function tdShown() {
  const q = tdState.q.trim().toLowerCase();
  const sorts = {
    custom: (a, b) => (a.order ?? Infinity) - (b.order ?? Infinity) || (a.due || "~").localeCompare(b.due || "~"),
    due: (a, b) => (a.due || "~").localeCompare(b.due || "~"),
    important: (a, b) => b.important - a.important,
    alpha: (a, b) => a.summary.localeCompare(b.summary),
    created: (a, b) => (b.created || "").localeCompare(a.created || ""),
  };
  return tdState.tasks
    .filter((t) => (q ? `${t.summary} ${t.notes} ${t.steps.map((s) => s.text).join(" ")}`.toLowerCase().includes(q) : tdIn(t, tdState.list)))
    .sort(sorts[tdState.sort]);
}
function tdBucket(t) {
  if (!t.due) return "none";
  const n = tdDays(t.due);
  return n < 0 ? "over" : n === 0 ? "today" : n === 1 ? "tomorrow" : n <= 7 ? "week" : "later";
}

export async function openTasks() {
  tdState.list = userSetting("rmail.todo.list") || tdState.list;
  const view = showView("tasks");
  view.classList.add("web-td");
  const side = node("nav", "web-td__side");
  side.setAttribute("aria-label", i18n.t("Lists"));
  const center = node("section", "web-td__center");
  center.setAttribute("aria-label", i18n.t("Tasks"));
  center.append(node("div", "web-td__head"), tdAddForm(), node("div", "web-td__scroll"));
  const detail = node("aside", "web-td__detail");
  detail.setAttribute("aria-label", i18n.t("Task details"));
  detail.hidden = true;
  view.append(side, center, detail);
  await tdReload();
  view.querySelector(".web-td__add input").focus();
}

async function tdReload() {
  try {
    const data = await api("/tasks");
    tdState.tasks = (data.tasks || []).map((t) => ({ steps: [], notes: "", list: "", my_day: "", repeat: "none", ...t }));
    noteTaskReminders(tdState.tasks);
  } catch (error) {
    toast(error.message, "error");
  }
  if (tdState.selected && !tdFind(tdState.selected)) tdState.selected = null;
  tdRender();
}

function tdButton(label, className, onClick, iconName, title) {
  const b = node("button", className, label);
  b.type = "button";
  if (iconName) b.prepend(icon(iconName));
  if (title) { b.title = title; b.setAttribute("aria-label", title); }
  if (onClick) b.addEventListener("click", onClick);
  return b;
}

function tdAddForm() {
  const form = node("form", "web-td__add");
  form.autocomplete = "off";
  const title = node("input");
  title.type = "text";
  title.maxLength = 250;
  title.placeholder = i18n.t("Add a task");
  title.setAttribute("aria-label", i18n.t("Add a task"));
  const star = tdButton("", "web-td__chip", () => { tdState.addImportant = !tdState.addImportant; star.classList.toggle("is-on", tdState.addImportant); }, "FavoriteStar", i18n.t("Mark as important"));
  const due = node("input");
  due.type = "date";
  due.setAttribute("aria-label", i18n.t("Due date"));
  due.addEventListener("change", () => { tdState.addDue = due.value; });
  const add = node("button", "mt-btn mt-btn--primary", i18n.t("Add"));
  add.type = "submit";
  form.append(icon("Add"), title, star, due, add);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const summary = title.value.trim();
    if (!summary) return;
    const list = tdState.list;
    const custom = !TD_SMART.some(([id]) => id === list) && list !== "tasks";
    const orders = tdState.tasks.map((t) => t.order).filter((o) => typeof o === "number");
    const body = {
      summary,
      due: tdState.addDue || (list === "planned" || list === "myday" ? null : null),
      list: custom ? list : "",
      important: tdState.addImportant || list === "important",
      my_day: list === "myday" ? tdDay() : "",
      order: (orders.length ? Math.min(...orders) : 0) - 1,
    };
    try {
      await api("/tasks", { method: "POST", body });
      title.value = "";
      due.value = "";
      tdState.addDue = "";
      tdState.addImportant = false;
      star.classList.remove("is-on");
      await tdReload();
      title.focus();
    } catch (error) {
      toast(error.message, "error");
    }
  });
  return form;
}

async function tdChange(t, change, message, undo) {
  try {
    await api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "PUT", body: change });
    if (message) tdToast(message, undo);
  } catch (error) {
    toast(error.message, "error");
  }
  await tdReload();
}

function tdToast(message, undo) {
  if (!undo) return toast(message);
  const item = node("div", "mt-toast web-cal__undo");
  item.append(icon("Info"), node("span", "", message));
  const button = node("button", "mt-btn mt-btn--link", t("Undo"));
  button.type = "button";
  button.addEventListener("click", async () => { item.remove(); await undo(); tdReload(); });
  item.appendChild(button);
  el("web-toast-host").appendChild(item);
  setTimeout(() => item.remove(), 6000);
}

function tdNextDue(due, repeat) {
  const d = new Date(`${due || tdDay()}T00:00:00`);
  if (repeat === "daily") d.setDate(d.getDate() + 1);
  else if (repeat === "weekdays") { do d.setDate(d.getDate() + 1); while (d.getDay() === 0 || d.getDay() === 6); }
  else if (repeat === "weekly") d.setDate(d.getDate() + 7);
  else {
    const day = d.getDate();
    if (repeat === "monthly") d.setMonth(d.getMonth() + 1);
    else d.setFullYear(d.getFullYear() + 1);
    // Jan 31 + 1 month lands in March: back to the last day of the month meant.
    if (d.getDate() !== day) d.setDate(0);
  }
  return wallTime(d).slice(0, 10);
}

// Done / open; a repeating task plans its next one when done.
async function tdToggle(t) {
  if (!t.completed && t.repeat !== "none" && t.repeat !== "custom") {
    const due = tdNextDue(t.due, t.repeat);
    const reminder = t.reminder ? tdRemAt(due, tdRemHm(t)) : "";
    try {
      await api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "PUT", body: { completed: true, repeat: "none" } });
      let created;
      try {
        created = await api("/tasks", {
          method: "POST",
          body: { summary: t.summary, notes: t.notes, due, list: t.list, important: t.important, steps: t.steps.map((s) => ({ text: s.text, done: false })), reminder, repeat: t.repeat, order: t.order ?? undefined },
        });
      } catch (error) {
        await api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "PUT", body: { completed: false, repeat: t.repeat } }).catch(() => {});
        throw error;
      }
      t.completed = true;
      t.repeat = "none";
      tdToast(i18n.t("Completed. Next one planned for {date}.", { date: tdDueText(due) }), async () => {
        try {
          await api(`/tasks/${encodeURIComponent(created.uid)}`, { method: "DELETE" });
          await api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "PUT", body: { completed: false, repeat: t.repeat } });
        } catch (error) {
          toast(error.message, "error");
        }
      });
      tdReload();
    } catch (error) {
      toast(error.message, "error");
    }
    return;
  }
  const done = !t.completed;
  await tdChange(t, { completed: done }, done ? i18n.t("Task completed.") : i18n.t("Task marked as not done."), () => api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "PUT", body: { completed: !done } }));
}

async function tdDelete(t) {
  try {
    await api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "DELETE" });
    if (tdState.selected === t.uid) tdState.selected = null;
    tdToast(i18n.t("Deleted “{title}”.", { title: t.summary }), () => api("/tasks", {
      method: "POST",
      body: { summary: t.summary, notes: t.notes, due: t.due, list: t.list, important: t.important, my_day: t.my_day, steps: t.steps, reminder: t.reminder ? `${new Date(t.reminder).toISOString().slice(0, 16)}Z` : "", repeat: t.repeat === "custom" ? "none" : t.repeat, order: t.order ?? undefined },
    }));
  } catch (error) {
    toast(error.message, "error");
  }
  await tdReload();
}

function tdRender() {
  const view = el("web-view");
  if (!view || !view.classList.contains("web-td")) return;
  tdRenderSide(view.querySelector(".web-td__side"));
  tdRenderHead(view.querySelector(".web-td__head"));
  view.querySelector(".web-td__add").hidden = tdState.list === "completed" && !tdState.q;
  const box = view.querySelector(".web-td__scroll");
  const keep = [box.scrollTop, box.scrollLeft];
  box.textContent = "";
  const shown = tdShown();
  const open = tdState.list === "completed" && !tdState.q ? shown : shown.filter((t) => !t.completed);
  const done = tdState.list === "completed" && !tdState.q ? [] : shown.filter((t) => t.completed);
  if (!shown.length) {
    const empty = node("div", "web-td__empty");
    empty.append(icon(tdState.list === "myday" ? "Clock" : "CheckList"), node("strong", "", tdState.q ? i18n.t("Nothing matches “{text}”.", { text: tdState.q }) : tdState.list === "myday" ? i18n.t("Focus on your day") : i18n.t("No tasks here")));
    empty.appendChild(node("p", "", tdState.q ? i18n.t("Try another word.") : tdState.list === "myday" ? i18n.t("Add tasks for today above. Tasks due today show here too.") : i18n.t("Add a task above.")));
    box.appendChild(empty);
  } else if (tdState.list === "completed" && !tdState.q) {
    const list = node("div", "web-td__plain");
    for (const t of open) list.appendChild(tdCard(t));
    box.appendChild(list);
  } else {
    const board = node("div", "web-td__board");
    for (const [key, name] of TD_BUCKETS) {
      const items = open.filter((t) => tdBucket(t) === key);
      if (key === "over" && !items.length) continue;
      const col = node("section", key === "over" ? "web-td__col is-over" : "web-td__col");
      col.dataset.bucket = key;
      col.setAttribute("aria-label", name);
      const h = node("h3", "", name);
      h.appendChild(node("small", "", String(items.length)));
      col.appendChild(h);
      for (const t of items) col.appendChild(tdCard(t));
      board.appendChild(col);
    }
    box.appendChild(board);
  }
  if (done.length) {
    const toggle = tdButton(i18n.t("Completed {count}", { count: done.length }), "web-td__donetoggle", () => { tdState.showDone = !tdState.showDone; tdRender(); }, tdState.showDone ? "ChevronDown" : "ChevronRight");
    toggle.setAttribute("aria-expanded", String(tdState.showDone));
    box.appendChild(toggle);
    if (tdState.showDone) {
      const list = node("div", "web-td__plain");
      for (const t of done) list.appendChild(tdCard(t));
      box.appendChild(list);
    }
  }
  [box.scrollTop, box.scrollLeft] = keep;
  tdRenderDetail(view.querySelector(".web-td__detail"));
}

function tdRenderSide(side) {
  side.textContent = "";
  const item = (id, name, iconName, color) => {
    const b = tdButton("", "web-td__list", () => { tdState.list = id; tdState.q = ""; tdState.selected = null; userSetting("rmail.todo.list", id); const s = el("web-td-search"); if (s) s.value = ""; tdRender(); }, iconName);
    if (color) { const dot = node("i", "web-td__dot"); dot.style.setProperty("--c", color); b.prepend(dot); }
    b.append(node("span", "", name), node("small", "", String(tdCount(id) || "")));
    b.title = name;
    b.dataset.list = id;
    b.setAttribute("aria-pressed", String(tdState.list === id && !tdState.q));
    side.appendChild(b);
  };
  for (const [id, name, ic] of TD_SMART) item(id, name, ic);
  side.appendChild(node("h4", "", i18n.t("My lists")));
  item("tasks", i18n.t("Tasks"), null, tdColor(""));
  for (const list of tdLists()) item(list, list, null, tdColor(list));
  side.appendChild(tdButton(i18n.t("New list"), "web-td__list web-td__newlist", tdNewList, "Add"));
}

function tdRenderHead(head) {
  head.textContent = "";
  const smart = TD_SMART.find(([id]) => id === tdState.list);
  const name = tdState.q ? i18n.t("Search: “{text}”", { text: tdState.q }) : smart ? smart[1] : tdListName(tdState.list === "tasks" ? "" : tdState.list);
  const h = node("h1", "web-td__title", name);
  if (smart && !tdState.q) h.prepend(icon(smart[2]));
  const sub = tdState.list === "myday" && !tdState.q
    ? new Date().toLocaleDateString(LOCALE, { weekday: "long", day: "numeric", month: "long" })
    : tdCount(tdState.list) === 1 ? i18n.t("1 open task") : i18n.t("{count} open tasks", { count: tdCount(tdState.list) });
  const search = node("input", "mt-input web-td__search");
  search.type = "search";
  search.id = "web-td-search";
  search.placeholder = i18n.t("Search tasks");
  search.setAttribute("aria-label", i18n.t("Search tasks"));
  search.value = tdState.q;
  search.addEventListener("input", () => { tdState.q = search.value; tdRender(); el("web-td-search")?.focus(); });
  const sort = node("select", "mt-input web-td__sort");
  sort.setAttribute("aria-label", i18n.t("Sort"));
  addOptions(sort, [["custom", i18n.t("My order")], ["due", i18n.t("Due date")], ["important", i18n.t("Importance")], ["alpha", i18n.t("Alphabetical")], ["created", i18n.t("Newest first")]]);
  sort.value = tdState.sort;
  sort.addEventListener("change", () => { tdState.sort = sort.value; tdRender(); });
  const titleBox = node("div", "web-td__titlebox");
  titleBox.append(h, node("p", "web-td__sub", sub));
  // Narrow screens hide the side panel; the lists come from this menu.
  const lists = node("select", "mt-input web-td__listsel");
  lists.setAttribute("aria-label", i18n.t("List"));
  addOptions(lists, [...TD_SMART.map(([id, n]) => [id, n]), ["tasks", i18n.t("Tasks")], ...tdLists().map((l) => [l, l])]);
  lists.value = tdState.list;
  lists.addEventListener("change", () => { tdState.list = lists.value; tdState.selected = null; userSetting("rmail.todo.list", lists.value); tdRender(); });
  head.append(titleBox, node("span", "web-td__spacer"), lists, search, sort);
  const custom = tdLists().includes(tdState.list);
  if (custom && !tdState.q) head.appendChild(tdButton(i18n.t("List"), "mt-btn", () => tdEditList(tdState.list), "Edit", null));
  head.appendChild(tdButton("", "mt-icon-btn", () => showView("mail"), "Mail", i18n.t("Back to mail")));
  // Focus stays in the search box while typing.
  if (document.activeElement?.id === "web-td-search") search.focus();
}

function tdCard(t) {
  const card = node("div", t.completed ? "web-td__card is-done" : "web-td__card");
  card.dataset.uid = t.uid;
  card.tabIndex = 0;
  card.draggable = !t.completed;
  card.setAttribute("role", "button");
  card.setAttribute("aria-selected", String(tdState.selected === t.uid));
  const check = tdButton("", "web-td__check", (event) => { event.stopPropagation(); tdToggle(t); }, "CheckMark", t.completed ? i18n.t("Mark as not done: {title}", { title: t.summary }) : i18n.t("Mark as done: {title}", { title: t.summary }));
  const body = node("span", "web-td__body");
  body.appendChild(node("span", "web-td__name", t.summary));
  const meta = node("span", "web-td__meta");
  const bit = (iconName, text, cls) => { const s = node("span", cls || ""); if (iconName) s.appendChild(icon(iconName)); s.appendChild(document.createTextNode(text)); meta.appendChild(s); };
  if (tdState.list !== (t.list || "tasks")) { const s = node("span", "web-td__listname", tdListName(t.list)); s.style.setProperty("--c", tdColor(t.list)); meta.appendChild(s); }
  if (t.my_day === tdDay() && tdState.list !== "myday") bit("Clock", i18n.t("My Day"));
  if (t.steps.length) bit("CheckList", i18n.t("{done} of {total}", { done: t.steps.filter((s) => s.done).length, total: t.steps.length }));
  if (t.due) bit("Calendar", tdDueText(t.due), !t.completed && tdDays(t.due) < 0 ? "is-over" : tdDays(t.due) === 0 ? "is-today" : "");
  if (t.reminder) bit("Ringer", new Date(t.reminder).toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" }));
  if (t.repeat !== "none") bit("Sync", (TD_REPEAT.find(([value]) => value === t.repeat) || [, t.repeat])[1]);
  if (t.notes) bit("TextDocument", i18n.t("Note"));
  if (meta.childNodes.length) body.appendChild(meta);
  const star = tdButton("", t.important ? "web-td__star is-on" : "web-td__star", (event) => { event.stopPropagation(); tdChange(t, { important: !t.important }, t.important ? i18n.t("Importance removed.") : i18n.t("Marked as important.")); }, t.important ? "FavoriteStarFill" : "FavoriteStar", t.important ? i18n.t("Remove importance") : i18n.t("Mark as important"));
  card.append(check, body, star);
  card.addEventListener("click", () => { tdState.selected = tdState.selected === t.uid ? null : t.uid; tdRender(); });
  card.addEventListener("keydown", (event) => { if (event.key === "Enter") { tdState.selected = t.uid; tdRender(); } });
  return card;
}

function tdRenderDetail(panel) {
  const t = tdFind(tdState.selected);
  panel.hidden = !t;
  panel.textContent = "";
  if (!t) return;
  const scroll = node("div", "web-td__dscroll");
  // Title, done, important, steps
  const top = node("div", "web-td__dbox");
  const titleRow = node("div", t.completed ? "web-td__dtitle is-done" : "web-td__dtitle");
  const title = node("textarea");
  title.rows = 1;
  title.maxLength = 250;
  title.value = t.summary;
  title.setAttribute("aria-label", i18n.t("Task title"));
  title.addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); title.blur(); } });
  title.addEventListener("change", () => { const v = title.value.trim(); if (v && v !== t.summary) tdChange(t, { summary: v }); else title.value = t.summary; });
  titleRow.append(
    tdButton("", "web-td__check", () => tdToggle(t), "CheckMark", t.completed ? i18n.t("Mark as not done") : i18n.t("Mark as done")),
    title,
    tdButton("", t.important ? "web-td__star is-on" : "web-td__star", () => tdChange(t, { important: !t.important }), t.important ? "FavoriteStarFill" : "FavoriteStar", i18n.t("Important")),
  );
  top.appendChild(titleRow);
  t.steps.forEach((step, index) => {
    const row = node("div", step.done ? "web-td__step is-done" : "web-td__step");
    const steps = () => t.steps.map((s) => ({ text: s.text, done: s.done }));
    row.append(
      tdButton("", "web-td__check web-td__check--sm", () => { const s = steps(); s[index].done = !s[index].done; tdChange(t, { steps: s }); }, "CheckMark", step.done ? i18n.t("Mark step as not done") : i18n.t("Mark step as done")),
      node("span", "", step.text),
      tdButton("", "mt-icon-btn web-td__stepx", () => { const s = steps(); s.splice(index, 1); tdChange(t, { steps: s }); }, "Close", i18n.t("Remove step")),
    );
    top.appendChild(row);
  });
  const addStep = node("label", "web-td__addstep");
  const stepInput = node("input");
  stepInput.maxLength = 300;
  stepInput.placeholder = t.steps.length ? i18n.t("Next step") : i18n.t("Add step");
  stepInput.setAttribute("aria-label", i18n.t("Add a step"));
  stepInput.addEventListener("keydown", async (event) => {
    if (event.key !== "Enter" || !stepInput.value.trim()) return;
    event.preventDefault();
    await tdChange(t, { steps: [...t.steps.map((s) => ({ text: s.text, done: s.done })), { text: stepInput.value.trim(), done: false }] });
    el("web-view")?.querySelector(".web-td__addstep input")?.focus();
  });
  addStep.append(icon("Add"), stepInput);
  top.appendChild(addStep);
  scroll.appendChild(top);
  // My Day
  const dayBox = node("div", "web-td__dbox");
  const inDay = t.my_day === tdDay();
  dayBox.appendChild(tdButton(inDay ? i18n.t("Added to My Day") : i18n.t("Add to My Day"), inDay ? "web-td__drow is-on" : "web-td__drow", () => tdChange(t, { my_day: inDay ? "" : tdDay() }, inDay ? i18n.t("Removed from My Day.") : i18n.t("Added to My Day.")), "Clock"));
  scroll.appendChild(dayBox);
  // Reminder, due, repeat, list
  const box = node("div", "web-td__dbox");
  const row = (iconName, control, on, clearLabel, clear) => {
    const r = node("label", on ? "web-td__drow is-on" : "web-td__drow");
    r.append(icon(iconName), control);
    if (on && clear) r.appendChild(tdButton("", "mt-icon-btn", (event) => { event.preventDefault(); clear(); }, "Close", clearLabel));
    box.appendChild(r);
  };
  const reminder = node("input");
  reminder.type = "time";
  reminder.value = tdRemHm(t);
  reminder.setAttribute("aria-label", t.due ? i18n.t("Reminder time on the due date") : i18n.t("Reminder time today"));
  reminder.addEventListener("change", () => {
    if (reminder.value && window.Notification && Notification.permission === "default") Notification.requestPermission();
  });
  reminder.addEventListener("change", () => tdChange(t, { reminder: reminder.value ? tdRemAt(t.due || tdDay(), reminder.value) : "" }, reminder.value ? i18n.t("Reminder at {time} {day}: a notification here and a mail from To Do.", { time: reminder.value, day: t.due ? tdDueInline(t.due) : i18n.t("today") }) : i18n.t("Reminder removed.")));
  row("Ringer", reminder, Boolean(t.reminder), i18n.t("Remove reminder"), () => tdChange(t, { reminder: "" }));
  const due = node("input");
  due.type = "date";
  due.value = t.due || "";
  due.setAttribute("aria-label", i18n.t("Due date"));
  due.addEventListener("change", () => {
    const change = { due: due.value };
    // The reminder moves with the due date.
    if (t.reminder && due.value) change.reminder = tdRemAt(due.value, tdRemHm(t));
    tdChange(t, change);
  });
  row("Calendar", due, Boolean(t.due), i18n.t("Remove due date"), () => tdChange(t, { due: "" }));
  const repeat = node("select");
  repeat.setAttribute("aria-label", i18n.t("Repeat"));
  addOptions(repeat, t.repeat === "custom" ? [...TD_REPEAT, ["custom", i18n.t("Custom (set in another app)")]] : TD_REPEAT);
  repeat.value = t.repeat;
  repeat.addEventListener("change", () => tdChange(t, repeat.value !== "none" && !t.due ? { repeat: repeat.value, due: tdDay() } : { repeat: repeat.value }));
  row("Sync", repeat, t.repeat !== "none");
  const list = node("select");
  list.setAttribute("aria-label", i18n.t("List"));
  addOptions(list, [["", i18n.t("Tasks")], ...tdLists().map((l) => [l, l])]);
  list.value = t.list || "";
  list.addEventListener("change", () => tdChange(t, { list: list.value }, i18n.t("Moved to {folder}.", { folder: tdListName(list.value) })));
  row("CheckList", list, false);
  scroll.appendChild(box);
  // Notes
  const notesBox = node("div", "web-td__dbox");
  const notes = node("textarea", "web-td__notes");
  notes.maxLength = 2000;
  notes.placeholder = i18n.t("Add a note");
  notes.value = t.notes;
  notes.setAttribute("aria-label", i18n.t("Note"));
  notes.addEventListener("change", () => { if (notes.value !== t.notes) tdChange(t, { notes: notes.value }); });
  notesBox.appendChild(notes);
  const linked = TASK_MAIL.exec(t.notes);
  if (linked) notesBox.appendChild(tdButton(i18n.t("Open message"), "mt-btn mt-btn--link", () => openLinkedMessage(Number(linked[1]), linked[2])));
  scroll.appendChild(notesBox);
  panel.appendChild(scroll);
  // Footer: close, dates, delete
  const foot = node("div", "web-td__dfoot");
  const when = t.completed && t.completed_at ? i18n.t("Completed {date}", { date: new Date(t.completed_at).toLocaleDateString(LOCALE, { day: "numeric", month: "short" }) }) : t.created ? i18n.t("Created {date}", { date: new Date(t.created).toLocaleDateString(LOCALE, { day: "numeric", month: "short" }) }) : "";
  const remove = tdButton("", "mt-icon-btn", () => {
    if (!remove.dataset.sure) { remove.dataset.sure = "1"; remove.className = "mt-btn mt-btn--danger"; remove.textContent = i18n.t("Delete task?"); return; }
    tdDelete(t);
  }, "Delete", i18n.t("Delete task"));
  foot.append(tdButton("", "mt-icon-btn", () => { tdState.selected = null; tdRender(); }, "Close", i18n.t("Close details")), node("span", "web-td__spacer"), node("span", "", when), node("span", "web-td__spacer"), remove);
  panel.appendChild(foot);
}

function tdNewList() {
  const field = node("input", "mt-input");
  field.maxLength = 50;
  field.placeholder = i18n.t("For example: Garden");
  dialog(i18n.t("New list"), field, i18n.t("Create"), () => {
    const name = field.value.trim().replace(/,/g, " ");
    if (!name) return false;
    if (["tasks", ...TD_SMART.flatMap(([id, n]) => [id, n.toLowerCase()])].includes(name.toLowerCase())) { toast(i18n.t("That name is taken by a built-in list."), "error"); return false; }
    if (!tdLists().some((l) => l.toLowerCase() === name.toLowerCase())) userSetting("rmail.todo.lists", JSON.stringify([...tdExtraLists(), name]));
    tdState.list = tdLists().find((l) => l.toLowerCase() === name.toLowerCase()) || name;
    tdRender();
    return true;
  });
}

function tdEditList(list) {
  const field = node("input", "mt-input");
  field.maxLength = 50;
  field.value = list;
  const backdrop = node("div", "mt-dialog-backdrop");
  const box = node("div", "mt-dialog");
  box.setAttribute("role", "dialog");
  box.setAttribute("aria-modal", "true");
  const head = node("div", "mt-dialog__head");
  head.appendChild(node("h2", "mt-dialog__title", i18n.t("Edit list")));
  const body = node("div", "mt-dialog__body");
  field.setAttribute("aria-label", i18n.t("List name"));
  const count = tdState.tasks.filter((t) => t.list === list).length;
  body.append(field, node("p", "web-setting__hint", count === 1 ? i18n.t("1 task in this list. The list name is saved with each task, so phones see it as the task's category.") : i18n.t("{count} tasks in this list. The list name is saved with each task, so phones see it as the task's category.", { count })));
  const foot = node("div", "mt-dialog__foot");
  const close = () => backdrop.remove();
  const remove = tdButton(i18n.t("Delete list"), "mt-btn", async () => {
    if (!remove.dataset.sure) { remove.dataset.sure = "1"; remove.textContent = count ? i18n.t("Delete the list and {count} tasks?", { count }) : i18n.t("Delete this list?"); remove.classList.add("mt-btn--danger"); return; }
    const results = await Promise.allSettled(tdState.tasks.filter((t) => t.list === list).map((t) => api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "DELETE" })));
    const failed = results.filter((r) => r.status === "rejected");
    if (failed.length) {
      toast(failed[0].reason?.message || i18n.t("Request failed"), "error");
      tdReload();
      return;
    }
    userSetting("rmail.todo.lists", JSON.stringify(tdExtraLists().filter((l) => l !== list)));
    tdState.list = "tasks";
    close();
    toast(i18n.t("List “{list}” deleted.", { list }));
    tdReload();
  });
  const save = tdButton(i18n.t("Save"), "mt-btn mt-btn--primary", async () => {
    const name = field.value.trim().replace(/,/g, " ");
    if (!name || name === list) return close();
    const results = await Promise.allSettled(tdState.tasks.filter((t) => t.list === list).map((t) => api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "PUT", body: { list: name } })));
    const failed = results.filter((r) => r.status === "rejected");
    if (failed.length) {
      toast(failed[0].reason?.message || i18n.t("Request failed"), "error");
      tdReload();
      return;
    }
    userSetting("rmail.todo.lists", JSON.stringify([...tdExtraLists().filter((l) => l !== list), name]));
    tdState.list = name;
    close();
    tdReload();
  });
  foot.append(remove, node("span", "web-td__spacer"), tdButton(i18n.t("Cancel"), "mt-btn", close), save);
  box.append(head, body, foot);
  backdrop.appendChild(box);
  backdrop.addEventListener("keydown", (event) => { if (event.key === "Escape") close(); if (event.key === "Enter" && event.target === field) save.click(); });
  el("web-dialog-host").appendChild(backdrop);
  field.focus();
}

// Drag: onto a column (due date), a list (move, My Day, Important) or a card (order).
let tdDragging = null;

export function writeTo(addresses) {
  showView("mail");
  openCompose("new");
  const to = document.querySelector("#web-compose .web-compose__input");
  if (to) to.value = addresses.join(", ");
}

// Side effects, run once by web.js after every module has loaded.
export function boot() {
  document.addEventListener("dragstart", (event) => {
    const card = event.target.closest?.(".web-td__card");
    if (!card) return;
    tdDragging = card.dataset.uid;
    card.classList.add("is-dragging");
    event.dataTransfer.effectAllowed = "move";
    event.dataTransfer.setData("text/plain", tdDragging);
  });
  document.addEventListener("dragend", () => {
    tdDragging = null;
    document.querySelectorAll(".web-td .is-dragging, .web-td .is-drop, .web-td .is-before").forEach((x) => x.classList.remove("is-dragging", "is-drop", "is-before"));
  });
  document.addEventListener("dragover", (event) => {
    if (!tdDragging) return;
    const target = event.target.closest?.(".web-td__card, .web-td__col, .web-td__list[data-list]");
    if (!target || target.dataset.bucket === "over" || ["all", "completed", "planned"].includes(target.dataset.list)) return;
    event.preventDefault();
    document.querySelectorAll(".web-td .is-drop, .web-td .is-before").forEach((x) => x !== target && x.classList.remove("is-drop", "is-before"));
    target.classList.add(target.classList.contains("web-td__card") ? "is-before" : "is-drop");
  });
  document.addEventListener("drop", (event) => {
    if (!tdDragging) return;
    const t = tdFind(tdDragging);
    const list = event.target.closest?.(".web-td__list[data-list]");
    const card = event.target.closest?.(".web-td__card");
    const col = event.target.closest?.(".web-td__col");
    if (!t || !(list || card || col)) return;
    event.preventDefault();
    if (list) {
      const id = list.dataset.list;
      if (id === "myday") tdChange(t, { my_day: tdDay() }, i18n.t("Added to My Day."));
      else if (id === "important") tdChange(t, { important: true }, i18n.t("Marked as important."));
      else if (!["all", "completed", "planned"].includes(id)) tdChange(t, { list: id === "tasks" ? "" : id }, i18n.t("Moved to {folder}.", { folder: id === "tasks" ? i18n.t("Tasks") : id }), () => api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "PUT", body: { list: t.list } }));
      return;
    }
    const bucket = col?.dataset.bucket;
    if (card && card.dataset.uid !== t.uid && (!col || tdBucket(tdFind(card.dataset.uid)) === tdBucket(t))) {
      // Reorder: between the card dropped on and the one above it.
      const ordered = tdShown().filter((x) => !x.completed && tdBucket(x) === tdBucket(t));
      const index = ordered.findIndex((x) => x.uid === card.dataset.uid);
      const above = ordered[index - 1];
      const below = ordered[index];
      const at = (x, fallback) => (typeof x?.order === "number" ? x.order : fallback);
      const order = above ? (at(above, index - 1) + at(below, index)) / 2 : at(below, 0) - 1;
      tdState.sort = "custom";
      tdChange(t, { order });
      return;
    }
    if (bucket && bucket !== "over" && bucket !== tdBucket(t)) {
      const n = TD_BUCKET_DAYS[bucket];
      const due = n === null ? "" : tdDay(n);
      const change = { due };
      if (t.reminder && due) change.reminder = tdRemAt(due, tdRemHm(t));
      tdChange(t, change, due ? i18n.t("Due {date}.", { date: tdDueInline(due) }) : i18n.t("Due date removed."), () => api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "PUT", body: { due: t.due || "" } }));
    }
  });
  document.addEventListener("keydown", (event) => {
    const view = el("web-view");
    if (!view || !view.classList.contains("web-td") || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.target.closest("input, textarea, select, [contenteditable]") || document.querySelector(".mt-dialog-backdrop")) return;
    const cards = [...view.querySelectorAll(".web-td__card")].map((c) => c.dataset.uid);
    const index = cards.indexOf(tdState.selected);
    const t = tdFind(tdState.selected);
    if (event.key === "n") { event.preventDefault(); view.querySelector(".web-td__add input").focus(); }
    else if (event.key === "/") { event.preventDefault(); el("web-td-search").focus(); }
    else if ((event.key === "ArrowDown" || event.key === "ArrowUp") && cards.length) {
      event.preventDefault();
      tdState.selected = cards[Math.max(0, Math.min(cards.length - 1, index + (event.key === "ArrowDown" ? 1 : -1)))];
      tdRender();
      view.querySelector(`.web-td__card[data-uid="${CSS.escape(tdState.selected)}"]`)?.focus();
    } else if (event.key === " " && t) { event.preventDefault(); tdToggle(t); }
    else if (event.key === "Delete" && t) tdDelete(t);
    else if (event.key === "Escape" && t) { tdState.selected = null; tdRender(); }
  });
}
