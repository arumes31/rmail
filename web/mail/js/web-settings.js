// Rmail web client: settings. An ES module; web.js loads every module, then starts them.
import { LOCALE, api, el, icon, localSetting, node, state, t, toast } from "/assets/web-core.js";
import { appPasswordSection, deviceSetupSection, passkeySection, sessionSection } from "/assets/web-signin.js";
import { folderLabel, loadFolders } from "/assets/web-folders.js";
import { loadMessages } from "/assets/web-list.js";
import { dialog } from "/assets/web-folderadmin.js";
import { labelled } from "/assets/web-calendar.js";
import { applyTheme } from "/assets/web-shell.js";
// Turn this browser's push subscription on or off. The server only stores
// the endpoint; pushes carry no payload, so no encryption keys are sent.
async function setPush(on) {
  const registration = await navigator.serviceWorker.ready;
  const current = await registration.pushManager.getSubscription();
  if (!on) {
    if (current) {
      await api("/mail/push/delete", { method: "POST", body: { endpoint: current.endpoint } });
      await current.unsubscribe();
    }
    return;
  }
  if ((await Notification.requestPermission()) !== "granted") throw new Error(t("Notifications are blocked for this site in the browser settings."));
  const { key } = await api("/mail/push");
  if (!key) throw new Error(t("Notifications are not available on this server."));
  const base64 = key.replace(/-/g, "+").replace(/_/g, "/");
  const applicationServerKey = Uint8Array.from(atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4)), (c) => c.charCodeAt(0));
  const subscription = current || (await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey }));
  try {
    await api("/mail/push", { method: "POST", body: { endpoint: subscription.endpoint } });
  } catch (error) {
    // The server did not take it: no browser subscription nobody pushes to.
    if (!current) await subscription.unsubscribe().catch(() => {});
    throw error;
  }
}

// ---- settings: out-of-office and inbox rules -------------------------------

// `startRule` (optional) opens Settings on Inbox rules with that new rule in the editor.
export async function openSettings(startRule) {
  closeSettings();
  // Without filter settings (no Sieve store) the account part still opens.
  let data = null;
  let filterError = "";
  try {
    data = await api("/mail/settings");
  } catch (error) {
    filterError = error.message;
  }
  const panel = node("aside", "web-settings");
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-modal", "true");
  panel.setAttribute("aria-label", t("Settings"));
  const head = node("header", "web-settings__head");
  head.appendChild(node("h2", "", t("Settings")));
  const close = node("button", "mt-icon-btn");
  close.type = "button";
  close.title = t("Close settings");
  close.setAttribute("aria-label", t("Close settings"));
  close.appendChild(icon("Close"));
  close.addEventListener("click", closeSettings);
  head.appendChild(close);
  panel.appendChild(head);
  const body = node("div", "web-settings__body");

  // Appearance and notifications
  const look = node("section", "web-settings__section");
  look.appendChild(node("h3", "", t("Appearance")));
  const theme = node("div", "web-segmented");
  theme.setAttribute("role", "radiogroup");
  theme.setAttribute("aria-label", t("Theme"));
  const markTheme = () => {
    for (const item of theme.children) item.setAttribute("aria-checked", String((localSetting("rmail.web.theme") || "") === item.value));
  };
  for (const [value, label] of [["", t("System")], ["light", t("Light")], ["dark", t("Dark")]]) {
    const choice = node("button", "web-segmented__item", label);
    choice.type = "button";
    choice.value = value;
    choice.setAttribute("role", "radio");
    choice.addEventListener("click", () => {
      localSetting("rmail.web.theme", value);
      applyTheme();
      markTheme();
    });
    theme.appendChild(choice);
  }
  markTheme();
  look.appendChild(node("span", "web-setting__label", t("Theme")));
  look.appendChild(theme);
  // Interface language; the page reloads in the new one.
  const language = node("div", "web-segmented");
  language.setAttribute("role", "radiogroup");
  language.setAttribute("aria-label", t("Language"));
  const chosen = window.RmailI18n ? window.RmailI18n.chosen() : "";
  for (const [value, label] of [["", t("Automatic")], ["en", "English"], ["de", "Deutsch"]]) {
    const choice = node("button", "web-segmented__item", label);
    choice.type = "button";
    choice.setAttribute("role", "radio");
    choice.setAttribute("aria-checked", String(chosen === value));
    choice.addEventListener("click", () => {
      if (!window.RmailI18n || chosen === value) return;
      window.RmailI18n.setLanguage(value);
      location.reload();
    });
    language.appendChild(choice);
  }
  look.appendChild(node("span", "web-setting__label", t("Language")));
  look.appendChild(language);
  if (window.Notification && Notification.permission !== "granted") {
    const notify = node("button", "mt-btn", t("Show desktop notifications for new mail and reminders"));
    notify.type = "button";
    notify.addEventListener("click", () => Notification.requestPermission());
    look.appendChild(notify);
  }
  // Web Push (per browser): a content-free "new mail" ping, also with webmail closed.
  if ("serviceWorker" in navigator && "PushManager" in window && window.Notification) {
    const pushRow = node("label", "web-setting");
    const push = node("input");
    push.type = "checkbox";
    pushRow.append(push, node("span", "web-setting__label", ` ${t("Notify this device of new mail, also when webmail is closed")}`));
    look.appendChild(pushRow);
    // On only when this browser is subscribed and the server has it for this account.
    navigator.serviceWorker.ready
      .then((registration) => registration.pushManager.getSubscription())
      .then((subscription) => subscription && api(`/mail/push?endpoint=${encodeURIComponent(subscription.endpoint)}`))
      .then((data) => {
        push.checked = Boolean(data && data.registered);
      })
      .catch(() => {});
    push.addEventListener("change", async () => {
      push.disabled = true;
      try {
        await setPush(push.checked);
      } catch (error) {
        push.checked = !push.checked;
        toast(error.message, "error");
      } finally {
        push.disabled = false;
      }
    });
  }
  look.appendChild(node("p", "web-setting__hint", t("Shortcuts: n new, r reply, a reply all, f forward, e archive, j/k next/previous, / search, Delete delete.")));
  body.appendChild(look);

  // Writing: the reply-all warning (per browser) and scheduled messages.
  const writing = node("section", "web-settings__section");
  writing.appendChild(node("h3", "", t("Writing")));
  const warnRow = node("label", "web-setting");
  const warn = node("input");
  warn.type = "checkbox";
  warn.checked = localSetting("rmail.web.replyAllWarn") !== "0";
  warn.addEventListener("change", () => localSetting("rmail.web.replyAllWarn", warn.checked ? "1" : "0"));
  warnRow.append(warn, node("span", "web-setting__label", ` ${t("Ask before replying to all of a mailing list or more than 10 people")}`));
  writing.appendChild(warnRow);
  writing.appendChild(node("span", "web-setting__label", t("Scheduled messages")));
  const scheduledList = node("ul", "web-scheduled");
  writing.appendChild(scheduledList);
  const showScheduled = async () => {
    scheduledList.textContent = "";
    const data = await api("/mail/scheduled").catch(() => ({ scheduled: [] }));
    if (!data.scheduled.length) scheduledList.appendChild(node("li", "web-setting__hint", t("No scheduled messages.")));
    for (const job of data.scheduled) {
      const row = node("li", "web-scheduled__item");
      const when = new Date(job.send_at * 1000).toLocaleString(LOCALE, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
      row.appendChild(node("span", "web-scheduled__text", `${when} · ${job.to} · ${job.subject || t("(no subject)")}`));
      const cancel = node("button", "mt-btn", t("Cancel sending"));
      cancel.type = "button";
      cancel.addEventListener("click", async () => {
        try {
          await api("/mail/scheduled/cancel", { method: "POST", body: { id: job.id } });
          toast(t("Not sent. The message is back in Drafts."));
          loadFolders().catch(() => {});
          showScheduled();
        } catch (error) {
          toast(error.message, "error");
        }
      });
      row.appendChild(cancel);
      scheduledList.appendChild(row);
    }
  };
  showScheduled();
  body.appendChild(writing);

  // Personal: display name, signature, password
  const prefs = await api("/mail/prefs").catch(() => null);
  const personal = node("section", "web-settings__section");
  personal.appendChild(node("h3", "", t("Your account")));
  // Never an editor on empty values: leaving a field would save them over the stored ones.
  if (!prefs) personal.appendChild(node("p", "web-setting__hint", t("Your account settings could not be loaded. Reload the page to edit them.")));
  else {
    const displayName = node("input", "mt-input");
    displayName.value = prefs.display_name || "";
    personal.appendChild(labelled(t("Display name") + " ", displayName));
    const signature = node("textarea", "mt-textarea");
    signature.rows = 4;
    signature.value = prefs.signature || "";
    signature.setAttribute("aria-label", t("Signature"));
    personal.appendChild(node("span", "web-setting__label", t("Signature")));
    personal.appendChild(signature);
    const pgpKey = node("textarea", "mt-textarea");
    pgpKey.rows = 4;
    pgpKey.value = prefs.pgp_public_key || "";
    pgpKey.placeholder = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
    pgpKey.setAttribute("aria-label", t("PGP public key"));
    personal.appendChild(node("span", "web-setting__label", t("PGP public key (optional)")));
    personal.appendChild(pgpKey);
    personal.appendChild(node("p", "web-setting__hint", t("Sent with your mail (Autocrypt), so recipients' mail apps can encrypt replies to you. Only the public key; keep the private key in your mail app.")));
    // Canned responses are part of the same preferences record.
    const cannedList = node("div", "web-rules");
    const addCanned = (entry) => {
      const row = node("div", "web-setting web-canned");
      const name = node("input", "mt-input");
      name.placeholder = t("Name");
      name.maxLength = 80;
      name.value = entry.name || "";
      name.setAttribute("aria-label", t("Canned response name"));
      const text = node("textarea", "mt-textarea");
      text.rows = 3;
      text.maxLength = 8000;
      text.value = entry.text || "";
      text.setAttribute("aria-label", t("Canned response text"));
      const remove = node("button", "mt-icon-btn");
      remove.type = "button";
      remove.title = t("Remove canned response");
      remove.setAttribute("aria-label", t("Remove canned response"));
      remove.appendChild(icon("Delete"));
      remove.addEventListener("click", () => row.remove());
      row.append(name, text, remove);
      row.read = () => ({ name: name.value.trim(), text: text.value });
      cannedList.appendChild(row);
    };
    for (const entry of prefs.canned || []) addCanned(entry);
    const savePrefs = node("button", "mt-btn mt-btn--primary", t("Save account settings"));
    savePrefs.type = "button";
    // The name and signature also save when the field is left, so closing Settings never loses them.
    const saveAccount = async () => {
      const canned = Array.from(cannedList.children).map((row) => row.read()).filter((c) => c.name || c.text);
      try {
        await api("/mail/prefs", {
          method: "PUT",
          body: { display_name: displayName.value.trim(), signature: signature.value, pgp_public_key: pgpKey.value.trim(), canned },
        });
        state.signature = signature.value;
        state.canned = canned;
        el("web-me-name").textContent = displayName.value.trim() || prefs.mailbox_name || state.address || t("Signed in");
        toast(t("Saved."));
      } catch (error) {
        toast(error.message, "error");
      }
    };
    savePrefs.addEventListener("click", saveAccount);
    displayName.addEventListener("change", saveAccount);
    signature.addEventListener("change", saveAccount);
    personal.appendChild(node("span", "web-setting__label", t("Canned responses")));
    personal.appendChild(cannedList);
    const newCanned = node("button", "mt-btn", t("Add canned response"));
    newCanned.type = "button";
    newCanned.addEventListener("click", () => addCanned({}));
    personal.appendChild(newCanned);
    personal.appendChild(node("p", "web-setting__hint", t("Insert them while writing from the list next to Send.")));
    personal.appendChild(savePrefs);
    // Senders whose messages load remote images ("Always trust" in a message).
    personal.appendChild(node("span", "web-setting__label", t("Trusted senders")));
    const trusted = node("div", "web-trusted");
    const renderTrusted = (list) => {
      trusted.textContent = "";
      if (!list.length) trusted.appendChild(node("p", "web-setting__hint", t("None yet. Use “Always trust” above a message to add one.")));
      for (const sender of list) {
        const row = node("div", "web-trusted__row");
        row.appendChild(node("span", "", sender));
        const remove = node("button", "mt-btn mt-btn--link", t("Remove"));
        remove.type = "button";
        remove.addEventListener("click", async () => {
          try {
            await api("/mail/trusted", { method: "POST", body: { sender, trusted: false } });
            renderTrusted(list.filter((s) => s !== sender));
          } catch (error) {
            toast(error.message, "error");
          }
        });
        row.appendChild(remove);
        trusted.appendChild(row);
      }
    };
    renderTrusted(prefs.trusted_senders || []);
    personal.appendChild(trusted);
  }
  const currentPassword = node("input", "mt-input");
  currentPassword.type = "password";
  currentPassword.autocomplete = "current-password";
  const newPassword = node("input", "mt-input");
  newPassword.type = "password";
  newPassword.autocomplete = "new-password";
  personal.append(labelled(t("Current password") + " ", currentPassword), labelled(t("New password (12+ characters)") + " ", newPassword));
  const changePassword = node("button", "mt-btn", t("Change password"));
  changePassword.type = "button";
  changePassword.addEventListener("click", async () => {
    try {
      await api("/password", { method: "POST", body: { current: currentPassword.value, new: newPassword.value } });
      currentPassword.value = "";
      newPassword.value = "";
      toast(t("Password changed. Update it in your other mail apps too."));
    } catch (error) {
      toast(error.message, "error");
    }
  });
  personal.appendChild(changePassword);
  if (prefs && prefs.version) personal.appendChild(node("p", "web-setting__hint", t("About: Rmail {version}", { version: prefs.version })));
  body.appendChild(personal);
  body.appendChild(await passkeySection());
  body.appendChild(sessionSection());
  const appPasswords = await appPasswordSection();
  body.appendChild(appPasswords.section);
  body.appendChild(deviceSetupSection(appPasswords.render));

  if (!data) {
    body.appendChild(node("p", "web-setting__hint", t("Automatic replies and filters are not available: {error}", { error: filterError })));
    mountSettings(panel, body);
    return;
  }

  if (data.custom_script) {
    body.appendChild(
      node("p", "web-setting__hint", t("Your mailbox has a filter script that was set up with another program. Saving here replaces it."))
    );
  }

  // Out of office
  const away = node("section", "web-settings__section");
  away.appendChild(node("h3", "", t("Automatic replies")));
  const enabledRow = node("label", "web-setting");
  const enabled = node("input");
  enabled.type = "checkbox";
  enabled.checked = Boolean(data.vacation.enabled);
  enabledRow.append(enabled, node("span", "web-setting__label", ` ${t("Send automatic replies")}`));
  away.appendChild(enabledRow);
  const subject = node("input", "mt-input");
  subject.placeholder = t("Subject (optional)");
  subject.setAttribute("aria-label", t("Reply subject"));
  subject.value = data.vacation.subject || "";
  away.appendChild(subject);
  const message = node("textarea", "mt-textarea");
  message.rows = 6;
  message.placeholder = t("I am out of the office until …");
  message.setAttribute("aria-label", t("Reply message"));
  message.value = data.vacation.message || "";
  away.appendChild(message);
  const daysRow = node("label", "web-setting");
  const days = node("input", "mt-input");
  days.type = "number";
  days.min = "1";
  days.max = "30";
  days.value = String(data.vacation.days || 7);
  daysRow.append(node("span", "web-setting__label", t("Reply to the same sender at most every (days)") + " "), days);
  away.appendChild(daysRow);
  away.appendChild(node("p", "web-setting__hint", t("No reply goes to mailing lists, automatic mail or spam.")));
  // Set on a phone (ActiveSync): shown so nothing applies unseen.
  const when = (secs) => new Date(secs * 1000).toLocaleString();
  if (data.vacation.start && data.vacation.end) {
    away.appendChild(node("p", "web-setting__hint", t("Set on a phone: replies only from {start} to {end}.", { start: when(data.vacation.start), end: when(data.vacation.end) })));
  }
  if (data.vacation.external) {
    away.appendChild(node("p", "web-setting__hint", data.vacation.external.message
      ? t("Set on a phone: senders outside your domain get: {text} (changing the message here sends it to everyone).", { text: data.vacation.external.message })
      : t("Set on a phone: senders outside your domain get no reply (changing the message here replies to everyone).")));
  }
  body.appendChild(away);

  // Inbox rules
  const rulesSection = node("section", "web-settings__section");
  rulesSection.appendChild(node("h3", "", t("Inbox rules")));
  const list = node("div", "web-rules");
  const fieldOptions = [["from", t("From contains")], ["to", t("To or Cc contains")], ["subject", t("Subject contains")], ["body", t("Body contains")]];
  const actionOptions = [["move", t("Move to folder")], ["copy", t("Copy to folder")], ["delete", t("Delete")], ["forward", t("Forward to")], ["keep", t("Keep in Inbox (skip later rules)")]];
  const spamRow = node("label", "web-setting");
  const spamToJunk = node("input");
  spamToJunk.type = "checkbox";
  spamToJunk.checked = data.spam_to_junk !== false;
  spamRow.append(spamToJunk, node("span", "web-setting__label", ` ${t("Move mail marked as spam to Junk")}`));
  rulesSection.appendChild(spamRow);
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
  // Folders to move or copy into, by their display path (built once). Not the
  // Inbox itself: mail is there already ("Keep in Inbox" stops later rules).
  const folderOptions = (state.folders || []).map((f) => f.name).filter((n) => n.toUpperCase() !== "INBOX").map((n) => [n, folderLabel(n)]);
  const fieldLabel = Object.fromEntries(fieldOptions);
  const iconButton = (name, label, run) => {
    const button = node("button", "mt-icon-btn");
    button.type = "button";
    button.title = label;
    button.setAttribute("aria-label", label);
    button.appendChild(icon(name));
    button.addEventListener("click", run);
    return button;
  };
  const normalRule = (rule) => {
    // "Move to Inbox" saved earlier is the same as keep + stop.
    const toInbox = rule.action === "move" && String(rule.target || "").toUpperCase() === "INBOX";
    return {
      conditions: (rule.conditions && rule.conditions.length ? rule.conditions : [{ field: rule.field || "from", contains: rule.contains || "" }])
        .map((c) => ({ field: c.field || "from", contains: c.contains || "" })),
      match_any: Boolean(rule.match_any),
      action: toInbox ? "keep" : rule.action || "move",
      target: toInbox ? "" : rule.target || "",
      enabled: rule.enabled !== false,
    };
  };
  // The rules live in this array. The list shows one line per rule and builds
  // the full form only for the rule being edited, so many rules stay light.
  const rules = (data.rules || []).map(normalRule);
  let editing = null;
  const summary = (rule) => {
    const when = rule.conditions
      .map((c) => t("{field} “{text}”", { field: fieldLabel[c.field] || c.field, text: c.contains }))
      .join(rule.match_any ? t(" or ") : t(" and "));
    const then = rule.action === "delete"
      ? t("Delete")
      : rule.action === "keep"
        ? t("Keep in Inbox, skip later rules")
        : rule.action === "forward"
        ? t("Forward to {address}", { address: rule.target })
        : t(rule.action === "copy" ? "Copy to {folder}" : "Move to {folder}", { folder: folderLabel(rule.target || "INBOX") });
    return `${when} → ${then}`;
  };
  const filter = node("input", "mt-input web-rules__filter");
  filter.type = "search";
  filter.placeholder = t("Filter rules");
  filter.setAttribute("aria-label", t("Filter rules"));
  // The full form for one rule; commit() writes it back into the rule.
  const editor = (rule) => {
    const row = node("div", "web-rule");
    const head = node("div", "web-rule__head");
    const matchAny = select([["all", t("All of these match")], ["any", t("Any of these match")]], rule.match_any ? "any" : "all");
    matchAny.setAttribute("aria-label", t("How conditions combine"));
    head.append(node("span", "web-rule__when", t("When")), matchAny);
    const conditions = node("div", "web-rule__conditions");
    const addCondition = (condition) => {
      const line = node("div", "web-rule__condition");
      const field = select(fieldOptions, condition.field || "from");
      field.setAttribute("aria-label", t("Condition"));
      const contains = node("input", "mt-input");
      contains.placeholder = t("text to look for");
      contains.maxLength = 200;
      contains.value = condition.contains || "";
      contains.setAttribute("aria-label", t("Text to look for"));
      const drop = iconButton("Close", t("Remove condition"), () => { if (conditions.children.length > 1) line.remove(); });
      line.append(field, contains, drop);
      line.read = () => ({ field: field.value, contains: contains.value.trim() });
      conditions.appendChild(line);
      return contains;
    };
    for (const condition of rule.conditions) addCondition(condition);
    const more = node("button", "mt-btn mt-btn--link", t("Add condition"));
    more.type = "button";
    more.prepend(icon("Add"));
    more.addEventListener("click", () => { if (conditions.children.length < 10) addCondition({ field: "body" }).focus(); });
    const then = node("div", "web-rule__then");
    const action = select(actionOptions, rule.action);
    action.setAttribute("aria-label", t("Action"));
    const folder = select(folderOptions, rule.target);
    folder.setAttribute("aria-label", t("Folder"));
    // A folder saved earlier that no longer exists stays selectable.
    if (["move", "copy"].includes(rule.action) && rule.target && !folderOptions.some(([n]) => n === rule.target)) {
      const option = node("option", "", rule.target.toUpperCase() === "INBOX" ? t("Inbox") : t("{folder} (missing)", { folder: folderLabel(rule.target) }));
      option.value = rule.target;
      option.selected = true;
      folder.appendChild(option);
    }
    const address = node("input", "mt-input");
    address.type = "email";
    address.placeholder = "name@example.org";
    address.value = rule.action === "forward" ? rule.target : "";
    address.setAttribute("aria-label", t("Forward to address"));
    const sync = () => {
      folder.hidden = !["move", "copy"].includes(action.value);
      address.hidden = action.value !== "forward";
    };
    action.addEventListener("change", sync);
    sync();
    then.append(node("span", "web-rule__when", t("Then")), action, folder, address);
    const done = node("button", "mt-btn", t("Done"));
    done.type = "button";
    done.addEventListener("click", () => {
      commit();
      editing = null;
      renderRules();
      focusRule(rules.indexOf(rule), (row) => row.querySelector(".web-rule-row__text"));
    });
    // Run the rule as edited (saved or not) over the mail already in the Inbox.
    const run = node("button", "mt-btn", t("Run on Inbox now"));
    run.type = "button";
    run.title = t("Apply this rule to the messages already in the Inbox");
    run.addEventListener("click", () => {
      commit();
      if (rule.action === "forward") {
        toast(t("Forwarding applies only to new mail."), "error");
        return;
      }
      const ask = document.createTextNode(t("Apply “{rule}” to all messages in the Inbox now?", { rule: summary(rule) }));
      dialog(t("Run rule on Inbox"), ask, t("Run"), async () => {
        try {
          const result = await api("/mail/rules/apply", { method: "POST", body: { rule: { ...rule, target: rule.target.trim() } } });
          const done = [
            result.moved && t("{count} moved", { count: result.moved }),
            result.copied && t("{count} copied", { count: result.copied }),
            result.deleted && t("{count} deleted", { count: result.deleted }),
          ].filter(Boolean);
          const matched = done.length ? t("{count} matched: {details}.", { count: result.matched, details: done.join(", ") }) : t("{count} matched.", { count: result.matched });
          toast(result.truncated ? `${matched} ${t("Stopped early: the Inbox is too large to search in one go.")}` : matched);
          if (state.folder.toUpperCase() === "INBOX") loadMessages();
          loadFolders().catch(() => {});
          return true;
        } catch (error) {
          toast(error.message, "error");
          return false;
        }
      });
    });
    const foot = node("div", "web-rule__foot");
    foot.append(run, done);
    row.append(head, conditions, more, then, foot);
    const commit = () => {
      rule.conditions = Array.from(conditions.children).map((line) => line.read());
      rule.match_any = matchAny.value === "any";
      rule.action = action.value;
      rule.target = action.value === "forward" ? address.value.trim() : ["move", "copy"].includes(action.value) ? folder.value : "";
    };
    return { rule, form: row, commit, focus: () => conditions.querySelector("input").focus() };
  };
  const edit = (rule) => {
    if (editing) editing.commit();
    editing = editor(rule);
    renderRules();
    editing.focus();
  };
  const move = (index, step) => {
    const [rule] = rules.splice(index, 1);
    rules.splice(index + step, 0, rule);
    renderRules();
    // The arrow just used, or the other one when the rule reached an end.
    focusRule(index + step, (row) => {
      const [up, down] = row.querySelectorAll(".mt-icon-btn");
      const used = step < 0 ? up : down;
      return used.disabled ? (step < 0 ? down : up) : used;
    });
  };
  // Rebuilding the list drops focus: put it back on the rule's row, or on Add rule.
  const focusRule = (index, pick) => {
    const row = list.querySelector(`.web-rule-row[data-index="${index}"]`);
    ((row && pick(row)) || add).focus();
  };
  const renderRules = () => {
    list.textContent = "";
    filter.hidden = rules.length <= 10 && !filter.value;
    const query = filter.value.trim().toLowerCase();
    rules.forEach((rule, index) => {
      if (editing && editing.rule === rule) {
        list.appendChild(editing.form);
        return;
      }
      const text = summary(rule);
      if (query && !text.toLowerCase().includes(query)) return;
      const row = node("div", "web-rule-row");
      row.dataset.index = String(index);
      row.classList.toggle("is-off", !rule.enabled);
      const on = node("input");
      on.type = "checkbox";
      on.checked = rule.enabled;
      on.title = rule.enabled ? t("Rule is on; clear to turn it off") : t("Rule is off; check to turn it on");
      on.setAttribute("aria-label", t("Rule on"));
      on.addEventListener("change", () => {
        rule.enabled = on.checked;
        renderRules();
        focusRule(index, (row) => row.querySelector("input"));
      });
      const label = node("button", "web-rule-row__text", text);
      label.type = "button";
      label.title = t("Edit rule");
      label.addEventListener("click", () => edit(rule));
      const up = iconButton("ChevronUp", t("Move rule up"), () => move(index, -1));
      up.disabled = index === 0;
      const down = iconButton("ChevronDown", t("Move rule down"), () => move(index, 1));
      down.disabled = index === rules.length - 1;
      const remove = iconButton("Delete", t("Remove rule"), () => {
        rules.splice(index, 1);
        renderRules();
        focusRule(Math.min(index, rules.length - 1), (row) => row.querySelector(".web-rule-row__text"));
      });
      row.append(on, label, up, down, remove);
      list.appendChild(row);
    });
    if (!list.children.length) {
      list.appendChild(node("p", "web-setting__hint", rules.length ? t("No rule matches the filter.") : t("No rules yet.")));
    }
  };
  filter.addEventListener("input", renderRules);
  const readRules = () => {
    if (editing) editing.commit();
    return rules.map((rule) => ({ ...rule, target: rule.target.trim() }));
  };
  if (startRule) {
    rules.push(normalRule(startRule));
    editing = editor(rules[rules.length - 1]);
  }
  renderRules();
  rulesSection.append(filter, list);
  const add = node("button", "mt-btn", t("Add rule"));
  add.type = "button";
  add.addEventListener("click", () => {
    filter.value = "";
    rules.push(normalRule({}));
    edit(rules[rules.length - 1]);
  });
  rulesSection.appendChild(add);
  rulesSection.appendChild(node("p", "web-setting__hint", t("Rules run in order when mail arrives; the first move or delete that matches ends the list. Use the arrows to change the order; a rule that is turned off is kept but skipped.")));
  body.appendChild(rulesSection);

  const save = node("button", "mt-btn mt-btn--primary", t("Save"));
  save.type = "button";
  save.addEventListener("click", async () => {
    const payload = {
      // Spread first: a reply window or outside-sender text set on a phone (ActiveSync) is kept;
      // a window that is over is dropped, so turning replies on here sends them.
      vacation: {
        ...data.vacation,
        ...(data.vacation.end && data.vacation.end * 1000 < Date.now() ? { start: null, end: null } : {}),
        // A new message here is for everyone: the phone's outside-sender split ends.
        ...(message.value.trim() !== (data.vacation.message || "").trim() ? { external: null } : {}),
        enabled: enabled.checked, subject: subject.value, message: message.value, days: Number(days.value) || 7,
      },
      rules: readRules(),
      spam_to_junk: spamToJunk.checked,
    };
    try {
      await api("/mail/settings", { method: "PUT", body: payload });
      toast(t("Settings saved."));
      closeSettings();
    } catch (error) {
      toast(error.message, "error");
    }
  });
  body.appendChild(save);

  // Advanced: the Sieve script itself.
  const raw = node("section", "web-settings__section");
  raw.appendChild(node("h3", "", t("Filter script (Sieve)")));
  raw.appendChild(
    node("p", "web-setting__hint", t("For people who write Sieve themselves. Saving the script replaces the automatic replies and rules above, and saving those replaces this script."))
  );
  const script = node("textarea", "mt-textarea web-sieve");
  script.rows = 12;
  script.spellcheck = false;
  script.value = data.script || "";
  script.setAttribute("aria-label", t("Sieve script"));
  raw.appendChild(script);
  const saveScript = node("button", "mt-btn", t("Save script"));
  saveScript.type = "button";
  saveScript.addEventListener("click", async () => {
    try {
      await api("/mail/sieve", { method: "PUT", body: { script: script.value } });
      toast(script.value.trim() ? t("Script saved.") : t("Script removed."));
      closeSettings();
    } catch (error) {
      toast(error.message, "error");
    }
  });
  raw.appendChild(saveScript);
  body.appendChild(raw);
  mountSettings(panel, body, startRule ? rulesSection : null);
  if (startRule && editing) editing.focus();
}

// Settings opens as a centered window: one topic at a time, picked from the menu on the left.
function mountSettings(panel, body, startSection) {
  const nav = node("nav", "web-settings__nav");
  nav.setAttribute("aria-label", t("Settings topics"));
  const sections = [...body.querySelectorAll(":scope > .web-settings__section")];
  const show = (index) => {
    sections.forEach((section, i) => {
      section.hidden = i !== index;
      nav.children[i].classList.toggle("is-active", i === index);
      nav.children[i].setAttribute("aria-current", i === index ? "page" : "false");
    });
    body.scrollTop = 0;
  };
  sections.forEach((section, i) => {
    const tab = node("button", "web-settings__tab", section.querySelector("h3").textContent);
    tab.type = "button";
    tab.addEventListener("click", () => show(i));
    nav.appendChild(tab);
  });
  const main = node("div", "web-settings__main");
  main.append(nav, body);
  panel.appendChild(main);
  const backdrop = node("div", "web-settings-backdrop");
  backdrop.id = "web-settings";
  backdrop.appendChild(panel);
  backdrop.addEventListener("click", (event) => {
    if (event.target === backdrop) closeSettings();
  });
  backdrop.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeSettings();
  });
  for (const button of body.querySelectorAll(".mt-btn:not(.mt-btn--link):not(.mt-btn--danger)")) {
    if ([t("Save"), t("Save account settings"), t("Save script"), t("Change password")].includes(button.textContent)) button.classList.add("mt-btn--primary");
  }
  document.body.appendChild(backdrop);
  const first = Math.max(0, sections.indexOf(startSection));
  if (sections.length) show(first);
  (nav.children[first] || panel.querySelector("button")).focus();
}

function closeSettings() {
  const panel = el("web-settings");
  if (panel) panel.remove();
}
