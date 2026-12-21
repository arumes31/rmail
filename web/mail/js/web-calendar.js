// Rmail web client: calendar. An ES module; web.js loads every module, then starts them.
import { LOCALE, api, el, icon, localSetting, node, shared, state, t, toast } from "/assets/web-core.js";
import { noteReminders } from "/assets/web-shell.js";
// ---- calendar and people -------------------------------------------------------


export function showView(name) {
  const main = document.querySelector(".web-main");
  const commandbar = document.querySelector(".web-commandbar");
  let view = el("web-view");
  if (name === "mail") {
    if (view) view.remove();
    main.hidden = false;
    commandbar.hidden = false;
    return null;
  }
  main.hidden = true;
  commandbar.hidden = true;
  if (!view) {
    view = node("main", "web-view");
    view.id = "web-view";
    main.after(view);
  }
  view.textContent = "";
  view.className = "web-view";
  return view;
}

export function labelled(label, control) {
  const row = node("label", "web-setting");
  row.append(node("span", "web-setting__label", label), control);
  return row;
}

export function when(event) {
  if (event.all_day) return new Date(`${event.start}T00:00:00`).toLocaleDateString(LOCALE);
  const start = new Date(event.start);
  if (Number.isNaN(start.getTime())) return event.start;
  return start.toLocaleString(LOCALE, { dateStyle: "medium", timeStyle: "short" });
}

const REMINDERS = [
  ["", t("No reminder")],
  ["0", t("At start")],
  ["5", t("{count} minutes before", { count: 5 })],
  ["15", t("{count} minutes before", { count: 15 })],
  ["30", t("{count} minutes before", { count: 30 })],
  ["60", t("1 hour before")],
  ["1440", t("1 day before")],
];

// Reminder choice (minutes before start); keeps an uncommon value set elsewhere.
function reminderSelect(minutes) {
  const select = node("select", "mt-input");
  const current = minutes === null || minutes === undefined ? "" : String(minutes);
  const choices = REMINDERS.some(([value]) => value === current) ? REMINDERS : REMINDERS.concat([[current, t("{count} minutes before", { count: current })]]);
  for (const [value, label] of choices) {
    const option = node("option", "", label);
    option.value = value;
    select.appendChild(option);
  }
  select.value = current;
  return select;
}

const reminderValue = (select) => (select.value === "" ? null : Number(select.value));

export function addOptions(select, list) {
  for (const [value, label] of list) {
    const option = node("option", "", label);
    option.value = value;
    select.appendChild(option);
  }
}

// Browser-local wall clock: "2026-11-02T10:00:00".
export function wallTime(date) {
  const two = (n) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())}T${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`;
}

const browserZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || "";

// Repeat and end of a series ({freq, until, count} from the server). A rule
// the form cannot show is "custom" and only replaced when the user changes it.
function repeatControls(repeat) {
  const current = Object.assign({ freq: "none" }, repeat);
  // A UTC UNTIL is shown as the local day.
  if (current.until && current.until.endsWith("Z")) current.until = wallTime(new Date(current.until));
  if (current.until) current.until = current.until.slice(0, 10);
  const freq = node("select", "mt-input");
  addOptions(freq, [["none", t("Does not repeat")], ["daily", t("Daily")], ["weekly", t("Weekly")], ["monthly", t("Monthly")], ["yearly", t("Yearly")]]);
  if (current.freq === "custom") addOptions(freq, [["custom", t("Custom (set in another app)")]]);
  freq.value = current.freq;
  const ends = node("select", "mt-input");
  ends.setAttribute("aria-label", t("Repeat ends"));
  addOptions(ends, [["never", t("Never")], ["until", t("On date")], ["count", t("After a number of times")]]);
  ends.value = current.until ? "until" : current.count ? "count" : "never";
  const until = node("input", "mt-input");
  until.type = "date";
  until.value = current.until || "";
  until.setAttribute("aria-label", t("Last day"));
  const count = node("input", "mt-input");
  count.type = "number";
  count.min = "1";
  count.max = "1000";
  count.value = String(current.count || 10);
  count.setAttribute("aria-label", t("Number of times"));
  const end = node("span", "web-event__repeat-end");
  end.append(ends, until, count);
  const controls = {
    rows: [labelled(t("Repeat") + " ", freq), labelled(t("Repeat ends") + " ", end)],
    changed: false,
    // null for a custom rule (keep it). `clock` ("10:00:00", local) is the
    // start time of a timed event: UNTIL is then the last day's occurrence
    // as a UTC instant.
    value(clock) {
      if (freq.value === "custom") return null;
      const value = { freq: freq.value };
      if (freq.value !== "none" && ends.value === "until" && until.value) {
        value.until = until.value;
        const last = new Date(`${until.value}T${clock}`);
        if (clock && !Number.isNaN(last.getTime())) value.until_utc = last.toISOString();
      }
      if (freq.value !== "none" && ends.value === "count") value.count = Number(count.value);
      return value;
    },
  };
  const sync = () => {
    controls.rows[1].hidden = freq.value === "none" || freq.value === "custom";
    until.hidden = ends.value !== "until";
    count.hidden = ends.value !== "count";
  };
  for (const control of [freq, ends, until, count]) {
    control.addEventListener("change", () => {
      controls.changed = true;
      sync();
    });
  }
  sync();
  return controls;
}

// ---- calendar: Outlook-style day / week / month / agenda views ------------------
// Events come from /calendar/events per visible range (the server expands
// series). Moves and length changes apply to the whole series; meetings and
// calendars shared by others are read-only here.

const CAL_COLORS = ["var(--cal-1)", "var(--cal-2)", "var(--cal-3)", "var(--cal-4)", "var(--cal-5)", "var(--cal-6)"];
export const calState = { date: null, view: null, mini: null, search: "", hidden: new Set(), occ: [], scroll: undefined, sideClosed: false, owners: [], load: 0 };
export const calDay = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate());
export const calAddDays = (d, n) => { const x = new Date(d); x.setDate(x.getDate() + n); return x; };
const calAddMinutes = (d, n) => new Date(d.getTime() + n * 60000);
const calAddMonths = (d, n) => { const x = new Date(d); const day = x.getDate(); x.setDate(1); x.setMonth(x.getMonth() + n); x.setDate(Math.min(day, new Date(x.getFullYear(), x.getMonth() + 1, 0).getDate())); return x; };
const calSame = (a, b) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
const calIso = (d) => wallTime(d).slice(0, 10);
const calFromIso = (s) => { const [y, m, d] = s.split("-").map(Number); return new Date(y, m - 1, d); };
const calHm = (d) => d.toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" });
const calFmt = (d, options) => d.toLocaleDateString(LOCALE, options);
const calMinutes = (d) => d.getHours() * 60 + d.getMinutes();
// Wall-clock minutes between two local times (a move keeps the local time across DST).
const calWallDelta = (from, to) => Math.round((calDay(to) - calDay(from)) / 86400000) * 1440 + calMinutes(to) - calMinutes(from);
const calWeek = (d) => { const t = new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate())); const day = t.getUTCDay() || 7; t.setUTCDate(t.getUTCDate() + 4 - day); const y = new Date(Date.UTC(t.getUTCFullYear(), 0, 1)); return Math.ceil(((t - y) / 86400000 + 1) / 7); };
export const calOpt = (key, fallback) => { const v = localSetting(`rmail.cal.${key}`); return v === null ? fallback : v; };
const calWeekStart = () => Number(calOpt("weekstart", "1"));
const calWorkHours = () => calOpt("work", "8-17").split("-").map(Number);
const calStartOfWeek = (d) => { const x = calDay(d); return calAddDays(x, -((x.getDay() - calWeekStart() + 7) % 7)); };
const calMonday = (d) => { const x = calDay(d); return calAddDays(x, -((x.getDay() + 6) % 7)); };

function calRange() {
  const d = calState.date;
  if (calState.view === "day") return [calDay(d), calAddDays(calDay(d), 1)];
  if (calState.view === "workweek") { const m = calMonday(d); return [m, calAddDays(m, 5)]; }
  if (calState.view === "week") { const s = calStartOfWeek(d); return [s, calAddDays(s, 7)]; }
  if (calState.view === "month") { const s = calStartOfWeek(new Date(d.getFullYear(), d.getMonth(), 1)); return [s, calAddDays(s, 42)]; }
  return [calDay(d), calAddDays(calDay(d), 30)];
}

// Server event -> occurrence with local Date start/end.
function calOccurrence(event) {
  let start, end;
  if (event.all_day) {
    start = calFromIso(event.start.slice(0, 10));
    end = event.end ? calFromIso(event.end.slice(0, 10)) : calAddDays(start, 1);
    if (end <= start) end = calAddDays(start, 1);
  } else {
    start = new Date(event.start);
    end = event.end ? new Date(event.end) : calAddMinutes(start, 30);
    if (Number.isNaN(start.getTime())) return null;
    if (!(end > start)) end = calAddMinutes(start, 30);
  }
  const sameUser = (a, b) => String(a || "").toLowerCase() === String(b || "").toLowerCase();
  const mine = !state.address || sameUser(event.owner, state.address);
  return { event, start, end, key: `${event.uid}@${start.getTime()}`, mine, editable: mine && !event.scheduled, allDay: event.all_day || end - start >= 86400000 };
}
const calColor = (occ) => CAL_COLORS[Math.max(0, calState.owners.indexOf(occ.event.owner)) % CAL_COLORS.length];
const calOwnerName = (owner) => (!owner || String(owner).toLowerCase() === String(state.address || "").toLowerCase() ? t("Calendar") : owner);

function calVisible() {
  const q = calState.search.trim().toLowerCase();
  return calState.occ.filter((o) => !calState.hidden.has(o.event.owner) && (!q || `${o.event.summary} ${o.event.location}`.toLowerCase().includes(q)));
}

export async function openCalendar() {
  const view = showView("calendar");
  view.classList.add("web-cal");
  if (!calState.date) {
    calState.date = calDay(new Date());
    calState.mini = calState.date;
    calState.view = calOpt("view", window.innerWidth < 700 ? "day" : "week");
    calState.sideClosed = calOpt("side", "open") === "closed";
  }
  view.appendChild(calCommandBar());
  const main = node("div", "web-cal__main");
  main.append(node("aside", "web-cal__side"), node("section", "web-cal__view"));
  main.querySelector(".web-cal__view").setAttribute("aria-label", t("Calendar"));
  view.appendChild(main);
  view.classList.toggle("is-side-closed", calState.sideClosed);
  calPointer(main.querySelector(".web-cal__view"));
  await calLoad();
}

function calCommandBar() {
  const bar = node("div", "web-cal__cmd");
  const button = (label, className, onClick, iconName, title) => {
    const b = node("button", className, label);
    b.type = "button";
    if (iconName) b.prepend(icon(iconName));
    if (title) { b.title = title; b.setAttribute("aria-label", title); }
    b.addEventListener("click", onClick);
    return b;
  };
  bar.append(
    button("", "mt-icon-btn", () => {
      const view = el("web-view");
      if (window.innerWidth <= 760) view.classList.toggle("is-side-open");
      else {
        calState.sideClosed = !calState.sideClosed;
        localSetting("rmail.cal.side", calState.sideClosed ? "closed" : "open");
        view.classList.toggle("is-side-closed", calState.sideClosed);
        calRender();
      }
    }, "GlobalNavButton", t("Show or hide the side panel")),
    button(t("New event"), "mt-btn mt-btn--primary", () => calNewEvent(), "Add"),
    button(t("Today"), "mt-btn", () => { calState.date = calDay(new Date()); calState.mini = calState.date; calLoad(); }),
    button("", "mt-icon-btn", () => calGo(-1), "ChevronLeft", t("Previous")),
    button("", "mt-icon-btn", () => calGo(1), "ChevronRight", t("Next")),
  );
  const title = node("h1", "web-cal__title");
  title.id = "web-cal-title";
  title.setAttribute("aria-live", "polite");
  bar.appendChild(title);
  bar.appendChild(node("span", "web-cal__spacer"));
  const search = node("input", "mt-input web-cal__search");
  search.type = "search";
  search.placeholder = t("Search calendar");
  search.setAttribute("aria-label", t("Search calendar"));
  search.value = calState.search;
  search.addEventListener("input", () => { calState.search = search.value; calRender(); });
  bar.appendChild(search);
  const views = node("div", "web-cal__views");
  views.setAttribute("role", "group");
  views.setAttribute("aria-label", t("View"));
  for (const [value, label] of [["day", t("Day")], ["workweek", t("Work week")], ["week", t("Week")], ["month", t("Month")], ["agenda", t("Agenda")]]) {
    const b = node("button", "", label);
    b.type = "button";
    b.dataset.calView = value;
    b.addEventListener("click", () => calSetView(value));
    views.appendChild(b);
  }
  bar.appendChild(views);
  bar.append(
    button(t("Share"), "mt-btn", calShare, "SharedFolder"),
    button("", "mt-icon-btn", (e) => calSettingsMenu(e.currentTarget), "Settings", t("Calendar settings")),
    button("", "mt-icon-btn", () => showView("mail"), "Mail", t("Back to mail")),
  );
  return bar;
}

function calGo(step) {
  const d = calState.date;
  calState.date = calState.view === "day" ? calAddDays(d, step) : calState.view === "month" ? calAddMonths(d, step) : calAddDays(d, 7 * step);
  calState.mini = calState.date;
  calLoad();
}

function calSetView(value) {
  calState.view = value;
  calState.scroll = undefined;
  localSetting("rmail.cal.view", value);
  calLoad();
}

async function calLoad() {
  const [from, to] = calRange();
  const miniFrom = calStartOfWeek(new Date(calState.mini.getFullYear(), calState.mini.getMonth(), 1));
  const a = from < miniFrom ? from : miniFrom;
  const b = to > calAddDays(miniFrom, 42) ? to : calAddDays(miniFrom, 42);
  const load = ++calState.load;
  try {
    const data = await api(`/calendar/events?from=${calIso(calAddDays(a, -1))}&to=${calIso(calAddDays(b, 1))}`);
    if (load !== calState.load || !el("web-view")) return;
    noteReminders(data.events);
    calState.occ = data.events.map(calOccurrence).filter(Boolean).sort((x, y) => x.start - y.start || (y.end - y.start) - (x.end - x.start));
    const owners = [state.address, ...new Set(data.events.map((e) => e.owner))].filter(Boolean);
    calState.owners = [...new Set(owners)];
    if (data.note) toast(t("Some shared calendars are too large to show: {calendars}", { calendars: (data.too_large || []).join(", ") }), "error");
  } catch (error) {
    if (load !== calState.load || !el("web-view")) return;
    toast(error.message, "error");
  }
  calRender();
}

function calRender() {
  calClosePop();
  const view = el("web-view");
  if (!view || !view.classList.contains("web-cal")) return;
  const [a, b] = calRange();
  const d = calState.date;
  for (const button of view.querySelectorAll("[data-cal-view]")) button.setAttribute("aria-pressed", String(button.dataset.calView === calState.view));
  const last = calAddDays(b, -1);
  el("web-cal-title").textContent = calState.view === "day" ? calFmt(d, { weekday: "long", day: "numeric", month: "long", year: "numeric" })
    : calState.view === "month" ? calFmt(d, { month: "long", year: "numeric" })
    : calState.view === "agenda" ? t("From {date}", { date: calFmt(d, { day: "numeric", month: "long", year: "numeric" }) })
    : `${calFmt(a, a.getMonth() === last.getMonth() ? { day: "numeric" } : { day: "numeric", month: "short" })} – ${calFmt(last, { day: "numeric", month: "long", year: "numeric" })}`;
  calSide(view.querySelector(".web-cal__side"));
  const pane = view.querySelector(".web-cal__view");
  pane.textContent = "";
  if (calState.view === "month") calMonth(pane, a);
  else if (calState.view === "agenda") calAgenda(pane, a, b);
  else calGrid(pane, a, b);
}

function calSide(side) {
  side.textContent = "";
  const m = calState.mini;
  const first = calStartOfWeek(new Date(m.getFullYear(), m.getMonth(), 1));
  const [a, b] = calRange();
  const busy = new Set(calVisible().map((o) => calIso(o.start)));
  const today = new Date();
  const weekNumbers = calOpt("weeknums", "1") === "1";
  const mini = node("div", "web-cal__mini");
  const head = node("div", "web-cal__mini-head");
  const move = (step, label, iconName) => {
    const b2 = node("button", "mt-icon-btn");
    b2.type = "button";
    b2.title = label;
    b2.setAttribute("aria-label", label);
    b2.appendChild(icon(iconName));
    b2.addEventListener("click", () => { calState.mini = calAddMonths(calState.mini, step); calLoad(); });
    return b2;
  };
  head.append(move(-1, t("Previous month"), "ChevronLeft"), node("span", "", calFmt(m, { month: "long", year: "numeric" })), move(1, t("Next month"), "ChevronRight"));
  mini.appendChild(head);
  const grid = node("div", weekNumbers ? "web-cal__mini-grid has-weeks" : "web-cal__mini-grid");
  if (weekNumbers) grid.appendChild(node("span"));
  for (let i = 0; i < 7; i++) grid.appendChild(node("span", "web-cal__mini-dh", calFmt(calAddDays(first, i), { weekday: "narrow" })));
  for (let w = 0; w < 6; w++) {
    if (weekNumbers) grid.appendChild(node("span", "web-cal__mini-wn", String(calWeek(calAddDays(first, w * 7 + 3)))));
    for (let i = 0; i < 7; i++) {
      const day = calAddDays(first, w * 7 + i);
      const cell = node("button", "", String(day.getDate()));
      cell.type = "button";
      cell.setAttribute("aria-label", calFmt(day, { weekday: "long", day: "numeric", month: "long" }));
      cell.classList.toggle("is-out", day.getMonth() !== m.getMonth());
      cell.classList.toggle("is-today", calSame(day, today));
      cell.classList.toggle("is-range", ["day", "workweek", "week"].includes(calState.view) && day >= a && day < b);
      cell.classList.toggle("has-events", busy.has(calIso(day)));
      cell.addEventListener("click", () => {
        calState.date = day;
        calState.mini = day;
        el("web-view").classList.remove("is-side-open");
        calLoad();
      });
      grid.appendChild(cell);
    }
  }
  mini.appendChild(grid);
  side.appendChild(mini);
  const list = node("div", "web-cal__cals");
  list.appendChild(node("h2", "", t("Calendars")));
  for (const owner of calState.owners) {
    const row = node("label", "web-cal__cal");
    row.style.setProperty("--c", CAL_COLORS[calState.owners.indexOf(owner) % CAL_COLORS.length]);
    const check = node("input");
    check.type = "checkbox";
    check.checked = !calState.hidden.has(owner);
    check.addEventListener("change", () => {
      if (check.checked) calState.hidden.delete(owner);
      else calState.hidden.add(owner);
      calRender();
    });
    const name = node("span", "web-cal__calname", calOwnerName(owner));
    if (owner !== state.address) name.appendChild(node("small", "", ` ${t("shared with you")}`));
    row.append(check, name);
    list.appendChild(row);
  }
  side.appendChild(list);
  side.appendChild(node("p", "web-setting__hint", t("Calendar apps: CalDAV at {url} with your mailbox address and password.", { url: `${window.location.origin}/dav/` })));
}

function calEventFlags(occ, target) {
  const flags = node("span", "web-cal__flags");
  if (occ.event.recurring) flags.appendChild(icon("Sync"));
  if (occ.event.reminder !== null && occ.event.reminder !== undefined) flags.appendChild(icon("Ringer"));
  if (!occ.mine || occ.event.scheduled) flags.appendChild(icon("Lock"));
  if (flags.childNodes.length) target.appendChild(flags);
}

function calGrid(pane, a, b) {
  const days = [];
  for (let d = new Date(a); d < b; d = calAddDays(d, 1)) days.push(d);
  const hour = calHourHeight();
  const today = new Date();
  const list = calVisible().filter((o) => o.start < b && o.end > a);
  const allDay = list.filter((o) => o.allDay);
  const timed = list.filter((o) => !o.allDay);
  const wrap = node("div", "web-cal__grid");
  wrap.style.setProperty("--n", String(days.length));
  wrap.style.setProperty("--hh", `${hour}px`);
  const head = node("div", "web-cal__head");
  const weekNumbers = calOpt("weeknums", "1") === "1";
  head.appendChild(node("div", "web-cal__gut", weekNumbers ? t("W{week}", { week: calWeek(calAddDays(a, Math.min(3, days.length - 1))) }) : ""));
  const allRow = node("div", "web-cal__allday");
  allRow.appendChild(node("div", "web-cal__gut", t("All day")));
  const body = node("div", "web-cal__body");
  body.style.height = `${24 * hour}px`;
  const hours = node("div", "web-cal__hours");
  for (let h = 1; h < 24; h++) {
    const label = node("span", "", calHm(new Date(2000, 0, 1, h)));
    label.style.top = `${h * hour}px`;
    hours.appendChild(label);
  }
  body.appendChild(hours);
  const [workStart, workEnd] = calWorkHours();
  for (const d of days) {
    const isToday = calSame(d, today);
    const dayHead = node("button", isToday ? "web-cal__day is-today" : "web-cal__day");
    dayHead.type = "button";
    dayHead.append(node("span", "web-cal__wd", calFmt(d, { weekday: "short" })), node("span", "web-cal__dn", String(d.getDate())));
    dayHead.title = t("Open this day");
    dayHead.addEventListener("click", () => { calState.date = d; calState.mini = d; calSetView("day"); });
    head.appendChild(dayHead);
    const cell = node("div", "web-cal__allcell");
    cell.dataset.day = calIso(d);
    for (const occ of allDay.filter((o) => o.start < calAddDays(d, 1) && o.end > d)) cell.appendChild(calChip(occ, true));
    allRow.appendChild(cell);
    const col = node("div", isToday ? "web-cal__col is-today" : "web-cal__col");
    col.dataset.day = calIso(d);
    if (calOpt("shade", "1") === "1") {
      for (const [top, height] of [[0, workStart], [workEnd, 24 - workEnd]]) {
        const off = node("i", "web-cal__off");
        off.style.top = `${top * hour}px`;
        off.style.height = `${height * hour}px`;
        col.appendChild(off);
      }
    }
    // Overlapping events share the column side by side.
    const items = timed.filter((o) => o.start < calAddDays(d, 1) && o.end > d).map((o) => ({ o, s: Math.max(0, (o.start - d) / 60000), e: Math.min(1440, (o.end - d) / 60000) }));
    items.sort((x, y) => x.s - y.s || y.e - x.e);
    let group = [];
    let groupEnd = -1;
    const groups = [];
    for (const it of items) {
      if (it.s >= groupEnd && group.length) { groups.push(group); group = []; }
      group.push(it);
      groupEnd = Math.max(groupEnd, it.e);
    }
    if (group.length) groups.push(group);
    for (const g of groups) {
      const lanes = [];
      for (const it of g) {
        let lane = lanes.findIndex((end) => end <= it.s);
        if (lane < 0) { lane = lanes.length; lanes.push(0); }
        lanes[lane] = it.e;
        it.lane = lane;
      }
      for (const it of g) it.lanes = lanes.length;
    }
    for (const it of items) {
      const height = Math.max(((it.e - it.s) / 60) * hour - 2, 16);
      const ev = node("div", height < 32 ? "web-cal__ev is-short" : "web-cal__ev");
      ev.dataset.key = it.o.key;
      ev.tabIndex = 0;
      ev.setAttribute("role", "button");
      ev.style.setProperty("--c", calColor(it.o));
      ev.style.top = `${(it.s / 60) * hour}px`;
      ev.style.height = `${height}px`;
      ev.style.left = `calc(${(it.lane / it.lanes) * 100}% + 2px)`;
      ev.style.width = `calc(${100 / it.lanes}% - 5px)`;
      calEventFlags(it.o, ev);
      ev.appendChild(node("b", "", it.o.event.summary || t("(no title)")));
      ev.appendChild(node("span", "web-cal__when", `${calHm(it.o.start)} – ${calHm(it.o.end)}${it.o.event.location ? ` · ${it.o.event.location}` : ""}`));
      ev.setAttribute("aria-label", t("{title}, {start} to {end}", { title: it.o.event.summary, start: calHm(it.o.start), end: calHm(it.o.end) }));
      if (it.o.editable) ev.appendChild(node("i", "web-cal__resize"));
      col.appendChild(ev);
    }
    if (isToday) {
      const now = node("i", "web-cal__now");
      now.style.top = `${(calMinutes(today) / 60) * hour}px`;
      col.appendChild(now);
    }
    body.appendChild(col);
  }
  const scroller = node("div", "web-cal__scroll");
  scroller.appendChild(body);
  wrap.append(head, allRow, scroller);
  pane.appendChild(wrap);
  wrap.style.setProperty("--sbw", `${scroller.offsetWidth - scroller.clientWidth}px`);
  const top = calState.scroll ?? Math.max(0, (workStart - 0.5) * hour);
  // After layout, so the scroller has its final height.
  requestAnimationFrame(() => {
    scroller.scrollTop = top;
    scroller.addEventListener("scroll", () => { calState.scroll = scroller.scrollTop; }, { passive: true });
  });
}

function calChip(occ, allDay) {
  const chip = node("div", allDay ? "web-cal__chip is-all" : "web-cal__chip");
  chip.dataset.key = occ.key;
  chip.tabIndex = 0;
  chip.setAttribute("role", "button");
  chip.style.setProperty("--c", calColor(occ));
  chip.title = occ.event.summary;
  if (!allDay) chip.appendChild(node("span", "web-cal__tm", calHm(occ.start)));
  chip.appendChild(node("b", "", occ.event.summary || t("(no title)")));
  return chip;
}

function calMonth(pane, a) {
  const list = calVisible();
  const today = new Date();
  const month = calState.date.getMonth();
  const weekNumbers = calOpt("weeknums", "1") === "1";
  const grid = node("div", weekNumbers ? "web-cal__month has-weeks" : "web-cal__month");
  const head = node("div", "web-cal__mhead");
  if (weekNumbers) head.appendChild(node("span"));
  for (let i = 0; i < 7; i++) head.appendChild(node("span", "", calFmt(calAddDays(a, i), { weekday: "long" })));
  grid.appendChild(head);
  const rowHeight = ((pane.clientHeight || 600) - 30) / 6;
  const fits = Math.max(1, Math.floor((rowHeight - 26) / 22));
  for (let w = 0; w < 6; w++) {
    const row = node("div", "web-cal__mrow");
    if (weekNumbers) row.appendChild(node("span", "web-cal__mwn", String(calWeek(calAddDays(a, w * 7 + 3)))));
    for (let i = 0; i < 7; i++) {
      const d = calAddDays(a, w * 7 + i);
      const cell = node("div", "web-cal__mcell");
      cell.dataset.day = calIso(d);
      cell.classList.toggle("is-out", d.getMonth() !== month);
      cell.classList.toggle("is-today", calSame(d, today));
      const number = node("button", "web-cal__mdn", d.getDate() === 1 ? calFmt(d, { day: "numeric", month: "short" }) : String(d.getDate()));
      number.type = "button";
      number.title = t("Open this day");
      number.addEventListener("click", () => { calState.date = d; calState.mini = d; calSetView("day"); });
      cell.appendChild(number);
      const items = list.filter((o) => o.start < calAddDays(d, 1) && o.end > d);
      const shown = items.length > fits ? items.slice(0, fits - 1) : items;
      for (const occ of shown) cell.appendChild(calChip(occ, occ.allDay));
      if (items.length > shown.length) {
        const more = node("button", "web-cal__more", t("+{count} more", { count: items.length - shown.length }));
        more.type = "button";
        more.addEventListener("click", () => { calState.date = d; calState.mini = d; calSetView("day"); });
        cell.appendChild(more);
      }
      row.appendChild(cell);
    }
    grid.appendChild(row);
  }
  pane.appendChild(grid);
}

function calAgenda(pane, a, b) {
  const list = calVisible();
  const box = node("div", "web-cal__agenda");
  const today = new Date();
  for (let d = new Date(a); d < b; d = calAddDays(d, 1)) {
    const items = list.filter((o) => o.start < calAddDays(d, 1) && o.end > d);
    if (!items.length) continue;
    const day = node("div", calSame(d, today) ? "web-cal__aday is-today" : "web-cal__aday");
    const date = node("div", "web-cal__adate");
    date.append(node("b", "", String(d.getDate())), node("span", "", calFmt(d, { weekday: "long", month: "long" })));
    const rows = node("div", "web-cal__alist");
    for (const occ of items) {
      const row = node("div", "web-cal__aev");
      row.dataset.key = occ.key;
      row.tabIndex = 0;
      row.setAttribute("role", "button");
      row.style.setProperty("--c", calColor(occ));
      row.appendChild(node("span", "web-cal__tm", occ.allDay ? t("All day") : `${calHm(occ.start)} – ${calHm(occ.end)}`));
      const text = node("div");
      text.append(node("b", "", occ.event.summary || t("(no title)")), node("small", "", [occ.event.location, calOwnerName(occ.event.owner)].filter(Boolean).join(" · ")));
      row.appendChild(text);
      rows.appendChild(row);
    }
    day.append(date, rows);
    box.appendChild(day);
  }
  if (!box.childNodes.length) box.appendChild(node("p", "web-cal__empty", calState.search ? t("Nothing matches “{text}” in the next 30 days.", { text: calState.search }) : t("Nothing planned in the next 30 days.")));
  pane.appendChild(box);
}

const calHourHeight = () => Math.round(36 * Number(calOpt("zoom", "1")));
const calFind = (key) => calState.occ.find((o) => o.key === key);

// Pointer: drag events to move or resize them, drag empty time to create,
// drag month chips to another day; a plain click opens the details.
function calPointer(pane) {
  pane.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    const hour = calHourHeight();
    const evEl = event.target.closest(".web-cal__col .web-cal__ev");
    if (evEl) return calDragEvent(event, evEl, hour);
    const col = event.target.closest(".web-cal__col");
    if (col) return calDragCreate(event, col, hour);
    const chip = event.target.closest(".web-cal__mcell .web-cal__chip");
    if (chip) return calDragChip(event, chip);
    const cell = event.target.closest(".web-cal__mcell, .web-cal__allcell");
    if (cell && !event.target.closest("button, .web-cal__chip")) {
      const day = calFromIso(cell.dataset.day);
      cell.addEventListener("pointerup", (up) => calQuick(day, calAddDays(day, 1), true, up.clientX, up.clientY), { once: true });
    }
  });
  pane.addEventListener("click", (event) => {
    const item = event.target.closest(".web-cal__allcell .web-cal__chip, .web-cal__aev");
    if (!item) return;
    const occ = calFind(item.dataset.key);
    if (occ) calPeek(occ, event.clientX, event.clientY);
  });
  pane.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    const item = event.target.closest("[data-key]");
    if (!item) return;
    event.preventDefault();
    const occ = calFind(item.dataset.key);
    const rect = item.getBoundingClientRect();
    if (occ) calPeek(occ, rect.right, rect.top + 10);
  });
}

function calTrack(target, pointerId, move, up) {
  try { target.setPointerCapture(pointerId); } catch (_) { /* synthetic pointer */ }
  const end = (event) => {
    target.removeEventListener("pointermove", move);
    target.removeEventListener("pointerup", end);
    target.removeEventListener("pointercancel", end);
    up(event);
  };
  target.addEventListener("pointermove", move);
  target.addEventListener("pointerup", end);
  target.addEventListener("pointercancel", end);
}

function calDragEvent(start, evEl, hour) {
  const occ = calFind(evEl.dataset.key);
  if (!occ) return;
  const resize = start.target.classList.contains("web-cal__resize");
  const col = evEl.parentElement;
  const cols = [...col.parentElement.querySelectorAll(".web-cal__col")];
  const index = cols.indexOf(col);
  const width = col.getBoundingClientRect().width;
  const height = evEl.offsetHeight;
  const label = evEl.querySelector(".web-cal__when");
  let moved = false;
  let minutes = 0;
  let days = 0;
  calTrack(evEl, start.pointerId, (move) => {
    const dx = move.clientX - start.clientX;
    const dy = move.clientY - start.clientY;
    if (!occ.editable || (!moved && Math.hypot(dx, dy) < 5)) return;
    moved = true;
    calClosePop();
    evEl.classList.add("is-dragging");
    minutes = Math.round((dy / hour) * 4) * 15;
    if (resize) {
      minutes = Math.max(minutes, 15 - (occ.end - occ.start) / 60000);
      evEl.style.height = `${height + (minutes / 60) * hour}px`;
      if (label) label.textContent = `${calHm(occ.start)} – ${calHm(calAddMinutes(occ.end, minutes))}`;
    } else {
      days = Math.max(-index, Math.min(cols.length - 1 - index, Math.round(dx / width)));
      evEl.style.transform = `translate(${days * width}px, ${(minutes / 60) * hour}px)`;
      if (label) label.textContent = `${calHm(calAddMinutes(occ.start, minutes))} – ${calHm(calAddMinutes(occ.end, minutes))}`;
    }
  }, async (up) => {
    if (!moved) {
      calPeek(occ, up.clientX, up.clientY);
      return;
    }
    const body = resize ? { extend_minutes: minutes } : { shift_minutes: days * 1440 + minutes };
    await calSave(occ, body, resize ? t("Length changed.") : occ.event.recurring ? t("Series moved.") : t("Event moved."), resize ? { extend_minutes: -minutes } : { shift_minutes: -(days * 1440 + minutes) });
  });
}

function calDragCreate(start, col, hour) {
  calClosePop();
  const rect = col.getBoundingClientRect();
  const day = calFromIso(col.dataset.day);
  const snap = (y) => Math.max(0, Math.min(1440, Math.round(((y - rect.top) / hour) * 2) * 30));
  const first = Math.min(1410, Math.floor(((start.clientY - rect.top) / hour) * 2) * 30);
  let from = first;
  let to = first + 30;
  const box = node("div", "web-cal__sel");
  col.appendChild(box);
  const paint = () => {
    box.style.top = `${(from / 60) * hour}px`;
    box.style.height = `${((to - from) / 60) * hour}px`;
    box.textContent = `${calHm(calAddMinutes(day, from))} – ${calHm(calAddMinutes(day, to))}`;
  };
  paint();
  calTrack(col, start.pointerId, (move) => {
    const y = snap(move.clientY);
    if (y > first) { from = first; to = Math.max(first + 30, y); } else { from = Math.min(y, first); to = first + 30; }
    paint();
  }, (up) => {
    calQuick(calAddMinutes(day, from), calAddMinutes(day, to), false, up.clientX, up.clientY, box);
  });
}

function calDragChip(start, chip) {
  const occ = calFind(chip.dataset.key);
  if (!occ) return;
  let moved = false;
  let target = null;
  calTrack(chip, start.pointerId, (move) => {
    if (!occ.editable || (!moved && Math.hypot(move.clientX - start.clientX, move.clientY - start.clientY) < 5)) return;
    moved = true;
    chip.classList.add("is-dragging");
    const cell = document.elementFromPoint(move.clientX, move.clientY)?.closest(".web-cal__mcell");
    if (target && target !== cell) target.classList.remove("is-drop");
    target = cell;
    if (target) target.classList.add("is-drop");
  }, async (up) => {
    if (!moved) {
      calPeek(occ, up.clientX, up.clientY);
      return;
    }
    const days = target ? Math.round((calFromIso(target.dataset.day) - calDay(occ.start)) / 86400000) : 0;
    if (!days) {
      calRender();
      return;
    }
    await calSave(occ, { shift_minutes: days * 1440 }, occ.event.recurring ? t("Series moved.") : t("Event moved."), { shift_minutes: -days * 1440 });
  });
}

async function calSave(occ, body, message, undo) {
  try {
    await api(`/calendar/events/${encodeURIComponent(occ.event.uid)}`, { method: "PUT", body });
    calToast(message, undo ? async () => {
      try {
        await api(`/calendar/events/${encodeURIComponent(occ.event.uid)}`, { method: "PUT", body: undo });
        calLoad();
      } catch (error) {
        toast(error.message, "error");
      }
    } : null);
  } catch (error) {
    toast(error.message, "error");
  }
  calLoad();
}

function calToast(message, undo) {
  if (!undo) return toast(message);
  const item = node("div", "mt-toast");
  item.appendChild(icon("Info"));
  item.appendChild(node("span", "", message));
  const button = node("button", "mt-btn mt-btn--link", t("Undo"));
  button.type = "button";
  button.addEventListener("click", () => { item.remove(); undo(); });
  item.appendChild(button);
  item.classList.add("web-cal__undo");
  el("web-toast-host").appendChild(item);
  setTimeout(() => item.remove(), 6000);
}

// ---- calendar popovers --------------------------------------------------------

let calPopover = null;
let calSelection = null;
function calClosePop() {
  if (calPopover) calPopover.remove();
  if (calSelection) calSelection.remove();
  calPopover = null;
  calSelection = null;
}

function calPlace(pop, x, y) {
  const view = el("web-view");
  const box = view.getBoundingClientRect();
  view.appendChild(pop);
  const w = pop.offsetWidth;
  const h = pop.offsetHeight;
  let left = x - box.left + 12;
  if (left + w > box.width - 8) left = x - box.left - w - 12;
  left = Math.max(8, Math.min(left, box.width - w - 8));
  const top = Math.max(8, Math.min(y - box.top - 20, box.height - h - 8));
  pop.style.left = `${left}px`;
  pop.style.top = `${top}px`;
  calPopover = pop;
}

function calWhen(occ) {
  if (occ.allDay) {
    const last = calAddDays(occ.end, -1);
    return t("{date}, all day", { date: calSame(occ.start, last) ? calFmt(occ.start, { weekday: "long", day: "numeric", month: "long" }) : `${calFmt(occ.start, { day: "numeric", month: "short" })} – ${calFmt(last, { day: "numeric", month: "short", year: "numeric" })}` });
  }
  return `${calFmt(occ.start, { weekday: "long", day: "numeric", month: "long" })}, ${calHm(occ.start)} – ${calHm(occ.end)}`;
}

const CAL_REPEAT_TEXT = { daily: t("Repeats every day"), weekly: t("Repeats every week"), monthly: t("Repeats every month"), yearly: t("Repeats every year"), custom: t("Repeats (custom rule)") };

function calPeek(occ, x, y) {
  calClosePop();
  const pop = node("div", "web-cal__pop");
  pop.setAttribute("role", "dialog");
  pop.setAttribute("aria-label", occ.event.summary || t("Event"));
  pop.style.setProperty("--c", calColor(occ));
  const head = node("div", "web-cal__pophead");
  head.append(node("i", "web-cal__swatch"), node("h3", "", occ.event.summary || t("(no title)")));
  const close = node("button", "mt-icon-btn");
  close.type = "button";
  close.title = t("Close");
  close.setAttribute("aria-label", t("Close"));
  close.appendChild(icon("Close"));
  close.addEventListener("click", calClosePop);
  head.appendChild(close);
  pop.appendChild(head);
  const line = (iconName, text, extra) => {
    const row = node("div", "web-cal__poprow");
    row.append(icon(iconName), node("span", "", text));
    if (extra) row.lastChild.appendChild(node("small", "", extra));
    pop.appendChild(row);
  };
  const repeat = occ.event.repeat && occ.event.repeat.freq && occ.event.repeat.freq !== "none" ? CAL_REPEAT_TEXT[occ.event.repeat.freq] : "";
  line("Clock", calWhen(occ), repeat);
  if (occ.event.location) line("Globe", occ.event.location);
  line("Calendar", calOwnerName(occ.event.owner));
  if (occ.event.reminder !== null && occ.event.reminder !== undefined) line("Ringer", (REMINDERS.find(([v]) => v === String(occ.event.reminder)) || [0, t("{count} minutes before", { count: occ.event.reminder })])[1]);
  if (occ.event.description) line("TextDocument", occ.event.description);
  if (occ.event.scheduled) pop.appendChild(node("p", "web-setting__hint", t("This is a meeting: time and details change through its organiser. You can still set your reminder.")));
  else if (!occ.mine) pop.appendChild(node("p", "web-setting__hint", t("This calendar is shared with you to read.")));
  const actions = node("div", "web-cal__popacts");
  if (occ.mine) {
    const remove = node("button", "mt-btn", t("Delete"));
    remove.type = "button";
    remove.addEventListener("click", async () => {
      if (!remove.dataset.sure) {
        remove.dataset.sure = "1";
        remove.textContent = occ.event.recurring ? t("Delete the whole series?") : t("Delete this event?");
        remove.classList.add("mt-btn--danger");
        return;
      }
      try {
        await api(`/calendar/events/${encodeURIComponent(occ.event.uid)}`, { method: "DELETE" });
        toast(t("Event deleted."));
      } catch (error) {
        toast(error.message, "error");
      }
      calLoad();
    });
    const edit = node("button", "mt-btn mt-btn--primary", occ.editable ? t("Edit") : t("Reminder"));
    edit.type = "button";
    edit.addEventListener("click", () => { calClosePop(); calEditor(occ); });
    actions.append(remove, edit);
  }
  pop.appendChild(actions);
  calPlace(pop, x, y);
  (actions.querySelector(".mt-btn--primary") || close).focus();
}

function calQuick(start, end, allDay, x, y, selection) {
  calClosePop();
  calSelection = selection || null;
  const pop = node("div", "web-cal__pop");
  pop.setAttribute("role", "dialog");
  pop.setAttribute("aria-label", t("New event"));
  const title = node("input", "mt-input web-cal__titlefield");
  title.placeholder = t("Add a title");
  title.maxLength = 200;
  title.setAttribute("aria-label", t("Title"));
  pop.appendChild(title);
  const last = calAddDays(end, -1);
  const text = allDay
    ? t("{date}, all day", { date: `${calFmt(start, { weekday: "short", day: "numeric", month: "short" })}${last > start ? ` – ${calFmt(last, { weekday: "short", day: "numeric", month: "short" })}` : ""}` })
    : `${calFmt(start, { weekday: "short", day: "numeric", month: "short" })}, ${calHm(start)} – ${calHm(end)}`;
  const when = node("div", "web-cal__poprow");
  when.append(icon("Clock"), node("span", "", text));
  pop.appendChild(when);
  const location = node("input", "mt-input");
  location.placeholder = t("Add a location");
  location.setAttribute("aria-label", t("Location"));
  const where = node("div", "web-cal__poprow");
  where.append(icon("Globe"), location);
  pop.appendChild(where);
  const actions = node("div", "web-cal__popacts");
  const more = node("button", "mt-btn", t("More options"));
  more.type = "button";
  const save = node("button", "mt-btn mt-btn--primary", t("Save"));
  save.type = "button";
  actions.append(more, save);
  pop.appendChild(actions);
  const draft = () => ({ summary: title.value.trim(), location: location.value.trim(), start, end, allDay });
  const commit = () => calCreate({ ...draft(), summary: draft().summary || "(no title)", reminder: allDay ? 1440 : 15, repeat: null, description: "" });
  save.addEventListener("click", commit);
  title.addEventListener("keydown", (event) => { if (event.key === "Enter") commit(); });
  location.addEventListener("keydown", (event) => { if (event.key === "Enter") commit(); });
  more.addEventListener("click", () => { const d = draft(); calClosePop(); calEditor(null, d); });
  calPlace(pop, x, y);
  title.focus();
}

function calNewEvent() {
  const start = new Date();
  if (calSame(calState.date, start)) start.setMinutes(start.getMinutes() < 30 ? 30 : 60, 0, 0);
  else { start.setTime(calState.date.getTime()); start.setHours(9, 0, 0, 0); }
  calEditor(null, { summary: "", location: "", start, end: calAddMinutes(start, 30), allDay: false });
}

// POST body: timed events are stored in the browser's zone (wall-clock times).
function calTimes(start, end, allDay) {
  if (allDay) return { start: calIso(start), end: calIso(end), all_day: true };
  const zone = browserZone();
  return zone ? { start: wallTime(start), end: wallTime(end), all_day: false, zone } : { start: start.toISOString(), end: end.toISOString(), all_day: false };
}

async function calCreate(draft) {
  try {
    await api("/calendar/events", {
      method: "POST",
      body: { summary: draft.summary, location: draft.location, description: draft.description || "", reminder: draft.reminder, repeat: draft.repeat || undefined, ...calTimes(draft.start, draft.end, draft.allDay) },
    });
    toast(t("Added “{title}”.", { title: draft.summary }));
  } catch (error) {
    toast(error.message, "error");
  }
  calLoad();
}

// Free/busy of `addresses` for start..end: address -> "free" | "busy" | "tentative" | "unknown".
async function calAvailability(addresses, start, end) {
  const out = {};
  if (!addresses.length) return out;
  const to = new Date(Math.min(end.getTime(), start.getTime() + 31 * 86400000));
  const query = new URLSearchParams({ from: start.toISOString(), to: to.toISOString(), attendees: addresses.join(",") });
  const data = await api(`/calendar/freebusy?${query}`);
  for (const a of data.attendees || []) {
    const overlaps = (a.busy || []).filter((b) => new Date(b.start) < to && new Date(b.end) > start);
    out[a.address] = !a.known ? "unknown" : overlaps.some((b) => !b.tentative) ? "busy" : overlaps.length ? "tentative" : "free";
  }
  return out;
}

const calAvailabilityLabel = (status) => ({ free: t("Free"), busy: t("Busy"), tentative: t("Tentative") })[status] || t("Unknown");

// Attendees and a room for a new event, with their free/busy for the slot.
function calInviteRows(slot) {
  const people = node("input", "mt-input");
  people.placeholder = "name@example.org, …";
  people.setAttribute("aria-label", t("Attendees"));
  const room = node("select", "mt-input");
  room.setAttribute("aria-label", t("Room or equipment"));
  let resources = [];
  const status = node("p", "web-setting__hint");
  status.setAttribute("aria-live", "polite");
  const check = node("button", "mt-btn", t("Check availability"));
  check.type = "button";
  const addresses = () => people.value.split(/[,;\s]+/).map((a) => a.trim().toLowerCase()).filter((a) => a.includes("@"));
  const drawRooms = (found = {}) => {
    const chosen = room.value;
    room.textContent = "";
    addOptions(room, [["", t("No room or equipment")], ...resources.map((r) => {
      const label = `${r.name || r.address}${r.capacity ? ` (${r.capacity})` : ""}`;
      return [r.address, found[r.address] ? `${label} · ${calAvailabilityLabel(found[r.address])}` : label];
    })]);
    room.value = chosen;
  };
  const refresh = async () => {
    const range = slot();
    if (!range) return;
    const wanted = [...new Set([...addresses(), ...resources.map((r) => r.address)])].slice(0, 20);
    try {
      const found = await calAvailability(wanted, range.start, range.end);
      drawRooms(found);
      status.textContent = addresses().map((a) => `${a}: ${calAvailabilityLabel(found[a])}`).join(" · ");
    } catch (error) {
      status.textContent = error.message;
    }
  };
  check.addEventListener("click", refresh);
  api("/calendar/resources").then((data) => { resources = data.resources || []; drawRooms(); if (resources.length) refresh(); }).catch(() => {});
  drawRooms();
  const pair = node("span", "web-cal__pair");
  pair.append(people, check);
  return {
    rows: [labelled(t("Attendees") + " ", pair), labelled(t("Room or equipment") + " ", room), status],
    refresh,
    value: () => [...new Set([...addresses(), room.value].filter(Boolean))],
  };
}

// Full editor: a new event (occ null, draft given) or one of the user's own.
function calEditor(occ, draft) {
  const existing = Boolean(occ);
  const data = existing
    ? { summary: occ.event.summary, location: occ.event.location || "", description: occ.event.description || "", start: occ.start, end: occ.end, allDay: occ.allDay, reminder: occ.event.reminder, repeat: occ.event.repeat }
    : { description: "", reminder: draft.allDay ? 1440 : 15, repeat: null, ...draft };
  const readOnly = existing && !occ.editable;
  const backdrop = node("div", "mt-dialog-backdrop");
  const box = node("form", "mt-dialog web-cal__editor");
  box.setAttribute("role", "dialog");
  box.setAttribute("aria-modal", "true");
  const head = node("div", "mt-dialog__head");
  head.appendChild(node("h2", "mt-dialog__title", existing ? (readOnly ? t("Reminder") : t("Edit event")) : t("New event")));
  box.appendChild(head);
  const body = node("div", "mt-dialog__body web-cal__form");
  const title = node("input", "mt-input web-cal__titlefield");
  title.value = data.summary === "(no title)" ? "" : data.summary || "";
  title.placeholder = t("Add a title");
  title.maxLength = 200;
  title.required = true;
  title.disabled = readOnly;
  title.setAttribute("aria-label", t("Title"));
  body.appendChild(title);
  const allDay = node("input");
  allDay.type = "checkbox";
  allDay.checked = data.allDay;
  // The server keeps all-day and timed events apart once created.
  allDay.disabled = existing;
  const startDate = node("input", "mt-input");
  startDate.type = "date";
  startDate.value = calIso(data.start);
  const startTime = node("input", "mt-input");
  startTime.type = "time";
  startTime.step = 900;
  startTime.value = wallTime(data.start).slice(11, 16);
  startTime.setAttribute("aria-label", t("Start time"));
  const endShown = data.allDay ? calAddDays(data.end, -1) : data.end;
  const endDate = node("input", "mt-input");
  endDate.type = "date";
  endDate.value = calIso(endShown);
  const endTime = node("input", "mt-input");
  endTime.type = "time";
  endTime.step = 900;
  endTime.value = wallTime(data.end).slice(11, 16);
  endTime.setAttribute("aria-label", t("End time"));
  for (const field of [startDate, startTime, endDate, endTime]) field.disabled = readOnly;
  const pair = (a, b) => { const span = node("span", "web-cal__pair"); span.append(a, b); return span; };
  const location = node("input", "mt-input");
  location.value = data.location || "";
  location.placeholder = t("Room, address or call link");
  location.disabled = readOnly;
  const notes = node("textarea", "mt-textarea");
  notes.rows = 4;
  notes.value = data.description || "";
  notes.placeholder = t("Agenda, links, details");
  notes.disabled = readOnly;
  const reminder = reminderSelect(data.reminder);
  const repeat = repeatControls(existing ? data.repeat : null);
  body.append(labelled(t("All day") + " ", allDay), labelled(t("Starts") + " ", pair(startDate, startTime)), labelled(t("Ends") + " ", pair(endDate, endTime)));
  if (!readOnly && !(existing && occ.event.scheduled)) body.append(...repeat.rows);
  body.append(labelled(t("Reminder") + " ", reminder), labelled(t("Location") + " ", location), labelled(t("Notes") + " ", notes));
  // The slot as typed so far, for free/busy.
  const slot = () => {
    const start = allDay.checked ? calFromIso(startDate.value) : new Date(`${startDate.value}T${startTime.value || "09:00"}`);
    const end = allDay.checked ? calAddDays(calFromIso(endDate.value || startDate.value), 1) : new Date(`${endDate.value || startDate.value}T${endTime.value || "09:30"}`);
    return Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || end <= start ? null : { start, end };
  };
  const invite = existing ? null : calInviteRows(slot);
  if (invite) {
    body.append(...invite.rows);
    for (const field of [startDate, startTime, endDate, endTime]) field.addEventListener("change", invite.refresh);
  }
  if (existing && occ.event.recurring && !readOnly) body.appendChild(node("p", "web-setting__hint", t("Changes apply to every event in the series.")));
  const problem = node("p", "web-cal__problem");
  problem.setAttribute("role", "alert");
  body.appendChild(problem);
  box.appendChild(body);
  const sync = () => { startTime.hidden = allDay.checked; endTime.hidden = allDay.checked; };
  allDay.addEventListener("change", sync);
  sync();
  const foot = node("div", "mt-dialog__foot");
  const cancel = node("button", "mt-btn", t("Cancel"));
  cancel.type = "button";
  const save = node("button", "mt-btn mt-btn--primary", t("Save"));
  save.type = "submit";
  foot.append(cancel, save);
  box.appendChild(foot);
  backdrop.appendChild(box);
  const closeEditor = () => backdrop.remove();
  cancel.addEventListener("click", closeEditor);
  backdrop.addEventListener("click", (event) => { if (event.target === backdrop) closeEditor(); });
  backdrop.addEventListener("keydown", (event) => { if (event.key === "Escape") closeEditor(); });
  box.addEventListener("submit", async (event) => {
    event.preventDefault();
    const isAllDay = allDay.checked;
    const start = isAllDay ? calFromIso(startDate.value) : new Date(`${startDate.value}T${startTime.value || "09:00"}`);
    const end = isAllDay ? calAddDays(calFromIso(endDate.value || startDate.value), 1) : new Date(`${endDate.value || startDate.value}T${endTime.value || "09:30"}`);
    if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) { problem.textContent = t("Enter a start and an end."); return; }
    if (end <= start) { problem.textContent = t("The end must be after the start. Change the end date or time."); return; }
    if (!readOnly && !title.value.trim()) { problem.textContent = t("Give the event a title."); title.focus(); return; }
    save.disabled = true;
    try {
      if (!existing) {
        const series = repeat.value(isAllDay ? null : `${wallTime(start).slice(11)}`);
        await api("/calendar/events", {
          method: "POST",
          body: { summary: title.value.trim(), location: location.value.trim(), description: notes.value, reminder: reminderValue(reminder), repeat: series && series.freq !== "none" ? series : undefined, attendees: invite.value(), ...calTimes(start, end, isAllDay) },
        });
        toast(invite.value().length ? t("Added “{title}” and sent the invitations.", { title: title.value.trim() }) : t("Added “{title}”.", { title: title.value.trim() }));
      } else {
        const change = { reminder: reminderValue(reminder) };
        if (!readOnly) {
          Object.assign(change, { summary: title.value.trim(), location: location.value.trim(), description: notes.value });
          const shift = isAllDay ? Math.round((calDay(start) - calDay(occ.start)) / 86400000) * 1440 : calWallDelta(occ.start, start);
          const extend = isAllDay ? Math.round((end - start - (occ.end - occ.start)) / 86400000) * 1440 : Math.round((end - start - (occ.end - occ.start)) / 60000);
          if (shift) change.shift_minutes = shift;
          if (extend) change.extend_minutes = extend;
          const series = repeat.changed && !occ.event.scheduled ? repeat.value(isAllDay ? null : `${wallTime(start).slice(11)}`) : null;
          if (series) {
            change.repeat = series;
            // A one-off stored in UTC moves to this browser's zone when it starts repeating.
            if (!isAllDay && occ.event.start.endsWith("Z") && browserZone()) Object.assign(change, { zone: browserZone(), start: wallTime(start), end: wallTime(end) });
          }
        }
        await api(`/calendar/events/${encodeURIComponent(occ.event.uid)}`, { method: "PUT", body: change });
        toast(t("Saved."));
      }
      closeEditor();
      calLoad();
    } catch (error) {
      problem.textContent = error.message;
      save.disabled = false;
    }
  });
  document.body.appendChild(backdrop);
  (readOnly ? reminder : title).focus();
}

async function calShare() {
  const backdrop = node("div", "mt-dialog-backdrop");
  const box = node("div", "mt-dialog");
  box.setAttribute("role", "dialog");
  box.setAttribute("aria-modal", "true");
  const head = node("div", "mt-dialog__head");
  head.appendChild(node("h2", "mt-dialog__title", t("Share my calendar")));
  box.appendChild(head);
  const body = node("div", "mt-dialog__body web-cal__form");
  body.appendChild(node("p", "web-setting__hint", t("People you share with see your calendar in their webmail and calendar apps.")));
  let shares = [];
  let loaded = false;
  try {
    shares = (await api("/calendar/shares")).shares || [];
    loaded = true;
  } catch (error) {
    toast(error.message, "error");
  }
  const who = node("input", "mt-input");
  who.type = "email";
  who.placeholder = "name@example.org";
  who.setAttribute("aria-label", t("Share with"));
  const mode = node("select", "mt-input");
  mode.setAttribute("aria-label", t("Permission"));
  addOptions(mode, [["read", t("Can view")], ["write", t("Can edit")]]);
  const add = node("button", "mt-btn mt-btn--primary", t("Add"));
  add.type = "button";
  who.disabled = !loaded;
  mode.disabled = !loaded;
  add.disabled = !loaded;
  const row = node("span", "web-cal__pair");
  row.append(who, mode, add);
  body.appendChild(row);
  const list = node("div", "web-cal__shares");
  body.appendChild(list);
  const store = async () => {
    try {
      await api("/calendar/shares", { method: "PUT", body: { shares } });
      toast(t("Sharing saved."));
    } catch (error) {
      toast(error.message, "error");
    }
  };
  const draw = () => {
    list.textContent = "";
    if (!shares.length) list.appendChild(node("p", "web-setting__hint", t("Not shared with anyone.")));
    shares.forEach((share, index) => {
      const item = node("div", "web-cal__share");
      item.append(node("span", "", share.address), node("small", "", share.write ? t("Can edit") : t("Can view")));
      const remove = node("button", "mt-icon-btn");
      remove.type = "button";
      remove.title = t("Stop sharing with {address}", { address: share.address });
      remove.setAttribute("aria-label", remove.title);
      remove.appendChild(icon("Close"));
      remove.addEventListener("click", async () => { shares.splice(index, 1); draw(); await store(); });
      item.appendChild(remove);
      list.appendChild(item);
    });
  };
  add.addEventListener("click", async () => {
    const address = who.value.trim();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(address)) { who.focus(); return; }
    shares = shares.filter((s) => s.address.toLowerCase() !== address.toLowerCase()).concat([{ address, write: mode.value === "write" }]);
    who.value = "";
    draw();
    await store();
  });
  draw();
  box.appendChild(body);
  const foot = node("div", "mt-dialog__foot");
  const done = node("button", "mt-btn", t("Done"));
  done.type = "button";
  done.addEventListener("click", () => backdrop.remove());
  foot.appendChild(done);
  box.appendChild(foot);
  backdrop.appendChild(box);
  backdrop.addEventListener("click", (event) => { if (event.target === backdrop) backdrop.remove(); });
  backdrop.addEventListener("keydown", (event) => { if (event.key === "Escape") backdrop.remove(); });
  document.body.appendChild(backdrop);
  who.focus();
}

function calSettingsMenu(anchor) {
  calClosePop();
  const pop = node("div", "web-cal__pop web-cal__menu");
  pop.setAttribute("role", "dialog");
  pop.setAttribute("aria-label", t("Calendar settings"));
  pop.appendChild(node("h3", "", t("Calendar settings")));
  const select = (label, key, fallback, options) => {
    const control = node("select", "mt-input");
    addOptions(control, options);
    control.value = calOpt(key, fallback);
    control.addEventListener("change", () => { localSetting(`rmail.cal.${key}`, control.value); calState.scroll = undefined; calLoad(); });
    pop.appendChild(labelled(label, control));
  };
  const toggle = (label, key) => {
    const control = node("input");
    control.type = "checkbox";
    control.checked = calOpt(key, "1") === "1";
    control.addEventListener("change", () => { localSetting(`rmail.cal.${key}`, control.checked ? "1" : "0"); calLoad(); });
    pop.appendChild(labelled(label, control));
  };
  select(t("Week starts on") + " ", "weekstart", "1", [["1", t("Monday")], ["0", t("Sunday")]]);
  select(t("Working hours") + " ", "work", "8-17", [["7-16", "7:00 – 16:00"], ["8-17", "8:00 – 17:00"], ["9-18", "9:00 – 18:00"]]);
  select(t("Time scale") + " ", "zoom", "1", [["0.8", t("Compact")], ["1", t("Normal")], ["1.4", t("Large")]]);
  toggle(t("Week numbers") + " ", "weeknums");
  toggle(t("Shade non-working hours") + " ", "shade");
  // Stored on the server: other domains' users ask the server, not this browser.
  const share = node("input");
  share.type = "checkbox";
  share.disabled = true;
  api("/calendar/freebusy-sharing").then((data) => { share.checked = Boolean(data.other_domains); share.disabled = false; }).catch(() => {});
  share.addEventListener("change", async () => {
    try {
      await api("/calendar/freebusy-sharing", { method: "PUT", body: { other_domains: share.checked } });
      toast(t("Sharing saved."));
    } catch (error) {
      share.checked = !share.checked;
      toast(error.message, "error");
    }
  });
  pop.appendChild(labelled(t("Share my free/busy with users of other domains on this server") + " ", share));
  pop.appendChild(node("p", "web-setting__hint", t("Keys: N new event, T today, ← → previous/next, 1 day, 2 work week, 3 week, 4 month, 5 agenda.")));
  const rect = anchor.getBoundingClientRect();
  calPlace(pop, rect.left - 300, rect.bottom);
}


export async function loadContacts() {
  const data = await api("/contacts");
  shared.contactsCache = data.contacts;
  return shared.contactsCache;
}

// Side effects, run once by web.js after every module has loaded.
export function boot() {
  document.addEventListener("pointerdown", (event) => {
    if (calPopover && !calPopover.contains(event.target) && !event.target.closest(".web-cal__col, .web-cal__mcell, .web-cal__allcell, .web-cal__ev, .web-cal__chip, .web-cal__aev")) calClosePop();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && calPopover) calClosePop();
  });
  document.addEventListener("keydown", (event) => {
    const view = el("web-view");
    if (!view || !view.classList.contains("web-cal") || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.target.closest("input, textarea, select, [contenteditable]") || document.querySelector(".mt-dialog-backdrop")) return;
    const keys = {
      n: calNewEvent,
      t: () => { calState.date = calDay(new Date()); calState.mini = calState.date; calLoad(); },
      ArrowLeft: () => calGo(-1),
      ArrowRight: () => calGo(1),
      1: () => calSetView("day"),
      2: () => calSetView("workweek"),
      3: () => calSetView("week"),
      4: () => calSetView("month"),
      5: () => calSetView("agenda"),
    };
    if (keys[event.key]) {
      event.preventDefault();
      keys[event.key]();
    }
  });
  window.setInterval(() => {
    const now = document.querySelector(".web-cal__now");
    if (now) now.style.top = `${(calMinutes(new Date()) / 60) * calHourHeight()}px`;
  }, 60000);
  window.addEventListener("resize", () => {
    if (calState.view === "month" && document.querySelector(".web-cal__month")) calRender();
  });
}
