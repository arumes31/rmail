(() => {
  "use strict";

  // Rmail admin center. Every value shown comes from the authenticated admin
  // API; the bearer token lives only in this closure (never in web storage).
  const API = "/api/v1/admin";

  const session = { token: "", role: "", label: "" };

  const state = {
    route: "dashboard",
    selectedId: null,
    search: "",
    breaches: [],
  };

  const el = (id) => document.getElementById(id);

  function icon(name) {
    const span = document.createElement("span");
    span.className = `ms-Icon ms-Icon--${name}`;
    span.setAttribute("aria-hidden", "true");
    return span;
  }

  function node(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
  }

  function button(label, className, onClick) {
    const control = node("button", className, label);
    control.type = "button";
    if (onClick) control.addEventListener("click", onClick);
    return control;
  }

  function initials(name) {
    return String(name || "")
      .split(/[\s@.]+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((part) => part[0])
      .join("")
      .toUpperCase();
  }

  function toast(message, kind = "info") {
    const host = el("adm-toast-host");
    const item = node("div", `mt-toast${kind === "error" ? " mt-toast--error" : kind === "warning" ? " mt-toast--warning" : ""}`);
    item.appendChild(icon(kind === "error" ? "Error" : kind === "warning" ? "Warning" : "Info"));
    item.appendChild(node("span", "", message));
    host.appendChild(item);
    window.setTimeout(() => item.remove(), 4200);
  }

  // ---- API -----------------------------------------------------------------

  class ApiError extends Error {
    constructor(status, message, notConfigured) {
      super(message);
      this.status = status;
      // An unmounted (unconfigured) router answers 404 without a JSON error.
      this.notConfigured = notConfigured;
    }
  }

  async function api(path, method = "GET", body) {
    const headers = { Accept: "application/json" };
    if (session.token) headers.Authorization = `Bearer ${session.token}`;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    let response;
    try {
      response = await fetch(API + path, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: "same-origin",
        cache: "no-store",
      });
    } catch {
      throw new ApiError(0, "The server could not be reached.", false);
    }
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      const message = data && typeof data.error === "string" ? data.error : `HTTP ${response.status}`;
      throw new ApiError(response.status, message, response.status === 404 && !(data && data.error));
    }
    return data;
  }

  // Shared error path for page loads and actions. 401 always returns to login.
  function handleError(error, host) {
    if (error.status === 401) {
      showLogin("Your session has ended. Sign in again.");
      return;
    }
    if (!host && error.notConfigured) {
      toast("This feature is not configured on this server.", "error");
      return;
    }
    if (host && error.notConfigured) {
      host.textContent = "";
      host.appendChild(emptyPanel("Plug", "Not configured", "This feature is not enabled on this server. See the operator documentation for the setting that enables it."));
      return;
    }
    if (host) {
      host.textContent = "";
      host.appendChild(emptyPanel("Error", "Could not load", error.message));
    }
    toast(error.message, "error");
  }

  // ---- Formatting ----------------------------------------------------------

  function fmtTime(seconds) {
    const value = Number(seconds);
    if (!Number.isFinite(value) || value <= 0) return "-";
    return new Date(value * 1000).toLocaleString();
  }

  function fmtBytes(bytes) {
    const value = Number(bytes);
    if (!Number.isFinite(value)) return "-";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let size = value;
    let unit = 0;
    while (size >= 1024 && unit < units.length - 1) {
      size /= 1024;
      unit += 1;
    }
    return `${unit === 0 ? size : size.toFixed(1)} ${units[unit]}`;
  }

  function fmtDuration(seconds) {
    const value = Number(seconds);
    if (!Number.isFinite(value)) return "-";
    if (value < 120) return `${value} s`;
    if (value < 7200) return `${Math.round(value / 60)} min`;
    return `${Math.round(value / 3600)} h`;
  }

  function text(value) {
    if (value === null || value === undefined || value === "") return "-";
    if (typeof value === "boolean") return value ? "yes" : "no";
    return String(value);
  }

  // ---- Navigation ----------------------------------------------------------

  // `load` marks pages wired to a real endpoint; everything else shows the
  // "not available yet" panel.
  const NAV = [
    { id: "dashboard", label: "dashboard", icon: "Home", page: "dashboard" },
    {
      id: "recipients", label: "recipients", icon: "People",
      children: [["recipients/mailboxes", "mailboxes"], ["recipients/groups", "aliases & groups"], ["recipients/migration", "migration"]],
    },
    {
      id: "permissions", label: "permissions", icon: "Permissions",
      children: [["permissions/adminroles", "admin accounts"]],
    },
    {
      id: "organization", label: "organization", icon: "Org",
      children: [["organization/settings", "organization settings"], ["organization/sharing", "sharing"]],
    },
    {
      id: "protection", label: "protection", icon: "Shield",
      children: [["protection/quarantine", "quarantine"], ["protection/malware", "malware filter"], ["protection/spam", "spam filter"], ["protection/lists", "allow & block lists"], ["protection/llmantispam", "LLM antispam"], ["protection/dkim", "DKIM"]],
    },
    {
      id: "mailflow", label: "mail flow", icon: "MailForward",
      children: [["mailflow/queue", "queue"], ["mailflow/rules", "rules"], ["mailflow/deliveryreports", "delivery reports"], ["mailflow/messagetrace", "message trace"], ["mailflow/accepteddomains", "accepted domains"], ["mailflow/remotedomains", "remote domains"], ["mailflow/sendconnectors", "send connectors"]],
    },
    {
      id: "mobile", label: "mobile", icon: "CellPhone",
      children: [["mobile/deviceaccess", "mobile device access"], ["mobile/mailboxes", "mobile device mailboxes"]],
    },
    {
      id: "reporting", label: "reporting", icon: "BarChartVertical",
      children: [["reporting/traffic", "mail traffic"], ["reporting/logins", "sign-in log"], ["reporting/mailboxusage", "mailbox usage"], ["reporting/status", "server status"]],
    },
    {
      id: "servers", label: "servers", icon: "Server",
      children: [["servers/haraka", "SMTP status"], ["servers/connections", "connections"], ["servers/certificates", "certificates"], ["servers/redis", "Redis"], ["servers/databases", "databases"], ["servers/dns", "DNS health"]],
    },
  ];

  const PAGES = {
    dashboard: { title: "dashboard", load: loadDashboard },
    "mailflow/queue": { title: "queue", description: "Messages waiting for outbound delivery.", load: loadQueue },
    "protection/quarantine": { title: "quarantine", description: "Messages held by the antispam policy.", load: loadQuarantine },
    "protection/dkim": { title: "DKIM", description: "Signing keys per domain and the DNS records to publish.", load: loadDkim },
    "protection/spam": { title: "spam filter", description: "Actions taken on the spam score of inbound mail.", load: loadSpamFilter },
    "mailflow/rules": { title: "rules", description: "Mail flow rules: conditions on sender, recipients, subject, headers, attachments or size, and the actions to take.", load: loadRules },
    "protection/lists": { title: "allow & block lists", description: "Admin-wide IP, domain and sender lists, and each mailbox's safe and blocked senders.", load: loadLists },
    "recipients/mailboxes": { title: "mailboxes", description: "User mailboxes, forwarding and access.", load: loadMailboxes },
    "organization/settings": { title: "organization settings", description: "Name, help contact, language and time zone shown to users.", load: loadOrganization },
    "mailflow/messagetrace": { title: "message trace", description: "Find messages by sender, recipient or Message-ID and follow them from receipt to delivery (last 30 days).", load: (main) => loadTrace(main, "trace") },
    "mailflow/deliveryreports": { title: "delivery reports", description: "What happened to the messages a mailbox sent and received.", load: (main) => loadTrace(main, "mailbox") },
    "protection/malware": { title: "malware filter", description: "Virus and spam scanners checking inbound mail. Infected mail is rejected; a configured scanner that does not answer defers mail (451) instead of letting it through.", load: (main) => loadScanners("malware", main) },
    "protection/llmantispam": { title: "LLM antispam", description: "The optional local classifier and LLM second opinion (ANTISPAM_CLASSIFIER_URL, ANTISPAM_LLM_URL). It can only make handling stricter.", load: (main) => loadScanners("classifier", main) },
    "reporting/logins": { title: "sign-in log", description: "Recent IMAP, POP3 and ManageSieve sign-ins and failed attempts (kept in memory since the last restart).", load: loadLogins },
    "reporting/traffic": { title: "mail traffic", description: "Messages, spam and delivery results per day.", load: loadTraffic },
    "servers/dns": { title: "DNS health", description: "MX, SPF, DKIM and DMARC records of each accepted domain, as other mail servers see them.", load: loadDnsHealth },
    "permissions/adminroles": { title: "admin accounts", description: "Accounts that can sign in to this admin center. They are separate from mailboxes.", load: loadAdmins },
    "recipients/groups": { title: "aliases & groups", description: "Addresses without a mailbox that forward to one address (alias) or many (distribution group).", load: loadGroups },
    "mailflow/accepteddomains": { title: "accepted domains", description: "Domains this server receives mail for.", load: loadDomains },
    "reporting/mailboxusage": { title: "mailbox usage", description: "Storage quotas per mailbox and domain.", load: loadQuota },
    "reporting/status": { title: "server status", description: "Queue, daily counters, service connections and monitoring thresholds.", load: loadStatus },
    "servers/haraka": { title: "SMTP status", description: "Imported Haraka configuration and live SMTP counters.", load: loadHaraka },
    "servers/connections": { title: "connections", description: "Open client connections per service.", load: loadConnections },
    "servers/certificates": { title: "certificates", description: "Replace the TLS certificate used by the mail services.", load: loadCertificates },
    "servers/redis": { title: "Redis", description: "Flush cached Redis data.", load: loadRedis },
  };

  function routeFromHash() {
    return window.location.hash.replace(/^#\/?/, "").trim() || "dashboard";
  }

  function navigate(route) {
    if (routeFromHash() === route) render();
    else window.location.hash = `#/${route}`;
  }

  function primaryForRoute(route) {
    const first = route.split("/")[0];
    return NAV.find((item) => item.id === first) || NAV[0];
  }

  function pageTitle(route) {
    if (PAGES[route]) return PAGES[route].title;
    for (const item of NAV) {
      for (const [page, label] of item.children || []) if (page === route) return label;
    }
    return route;
  }

  function renderNavigation() {
    const primary = primaryForRoute(state.route);
    const nav = el("adm-prinav");
    nav.textContent = "";
    for (const item of NAV) {
      const control = button("", "adm-prinav__item", () => {
        state.search = "";
        navigate(item.page || item.children[0][0]);
      });
      if (item.id === primary.id) control.classList.add("is-selected");
      control.append(icon(item.icon), node("span", "", item.label));
      nav.appendChild(control);
    }
    const sec = el("adm-secnav");
    sec.textContent = "";
    const children = primary.children || [];
    sec.hidden = children.length === 0;
    for (const [page, label] of children) {
      const control = button(label, "adm-secnav__item", () => navigate(page));
      if (page === state.route) control.classList.add("is-selected");
      sec.appendChild(control);
    }
  }

  // ---- Building blocks -----------------------------------------------------

  function emptyPanel(iconName, title, message) {
    const panel = node("div", "mt-empty adm-empty");
    panel.append(icon(iconName), node("div", "mt-empty__title", title), node("p", "", message));
    return panel;
  }

  function pageHead(title, description) {
    const head = node("div", "adm-pagehead");
    const textBox = node("div", "adm-pagehead__text");
    textBox.appendChild(node("h2", "", title));
    if (description) textBox.appendChild(node("p", "", description));
    head.appendChild(textBox);
    return head;
  }

  function toolbar(actions, withSearch, onSearch) {
    const bar = node("div", "adm-toolbar");
    for (const action of actions) {
      const control = button("", `adm-toolbar__action${action.primary ? " is-primary" : ""}`, action.run);
      control.append(icon(action.icon), node("span", "", action.label));
      control.disabled = Boolean(action.disabled);
      bar.appendChild(control);
    }
    if (withSearch) {
      bar.appendChild(node("span", "adm-toolbar__sep"));
      const search = node("label", "adm-search");
      search.appendChild(icon("Search"));
      const input = document.createElement("input");
      input.type = "search";
      input.placeholder = "Search";
      input.setAttribute("aria-label", "Search the list");
      input.value = state.search;
      input.addEventListener("input", () => {
        state.search = input.value;
        onSearch();
      });
      search.appendChild(input);
      bar.appendChild(search);
    }
    return bar;
  }

  function statusClass(value) {
    const word = String(value).toLowerCase();
    if (/^(delivered|released|healthy|ok|yes|within)$/.test(word)) return "adm-grid__status--ok";
    if (/^(pending|deferred|warn|warning|active)$/.test(word)) return "adm-grid__status--warn";
    if (/^(failed|deleted|expired|exceeded|bad|breach)$/.test(word)) return "adm-grid__status--bad";
    return "";
  }

  // columns: [{ key, label, width?, status? }]; rows: plain objects of strings.
  function buildTable(columns, rows, onSelect) {
    const table = node("table", "adm-grid");
    const colgroup = document.createElement("colgroup");
    for (const column of columns) {
      const col = document.createElement("col");
      if (column.width) col.style.width = column.width;
      colgroup.appendChild(col);
    }
    table.appendChild(colgroup);
    const head = document.createElement("thead");
    const headRow = document.createElement("tr");
    for (const column of columns) headRow.appendChild(node("th", "", column.label));
    head.appendChild(headRow);
    table.appendChild(head);
    const tbody = document.createElement("tbody");
    for (const row of rows) {
      const tr = document.createElement("tr");
      if (onSelect) {
        tr.tabIndex = 0;
        if (row.id !== undefined && String(row.id) === String(state.selectedId)) tr.classList.add("is-selected");
        tr.addEventListener("click", () => onSelect(row));
        tr.addEventListener("keydown", (event) => {
          if (event.key === "Enter") onSelect(row);
        });
      }
      for (const column of columns) {
        const td = document.createElement("td");
        const value = text(row[column.key]);
        if (column.status) td.appendChild(node("span", `adm-grid__status ${statusClass(value)}`, value));
        else td.textContent = value;
        td.title = value;
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    return table;
  }

  function matchesSearch(row) {
    const needle = state.search.trim().toLowerCase();
    if (!needle) return true;
    return Object.values(row).some((value) => String(value ?? "").toLowerCase().includes(needle));
  }

  // List with search, row selection and an optional details pane.
  function listView(columns, rows, renderDetail) {
    const master = node("div", "adm-masterdetail");
    const listwrap = node("div", "adm-listwrap");
    const tableHost = node("div");
    const status = node("div", "adm-liststatus");
    const count = node("span");
    status.appendChild(count);
    listwrap.append(tableHost, status);
    master.appendChild(listwrap);
    const detail = renderDetail ? node("aside", "adm-details") : null;
    if (detail) master.appendChild(detail);

    function showDetail() {
      if (!detail) return;
      detail.textContent = "";
      const row = rows.find((item) => String(item.id) === String(state.selectedId));
      if (!row) detail.appendChild(node("div", "adm-details__empty", "Select an item to view its details."));
      else renderDetail(row, detail);
    }

    function update() {
      const visible = rows.filter(matchesSearch);
      tableHost.textContent = "";
      if (!visible.length) {
        tableHost.appendChild(node("div", "adm-listempty", rows.length ? "No items match the current filter." : "There are no items to show."));
      } else {
        tableHost.appendChild(
          buildTable(columns, visible, renderDetail ? (row) => {
            state.selectedId = row.id;
            update();
            showDetail();
          } : null)
        );
      }
      count.textContent = `Showing ${visible.length} of ${rows.length} items`;
    }

    update();
    showDetail();
    return { element: master, update, status };
  }

  function detailHead(pane, title, subtitle, badge) {
    const head = node("div", "adm-details__head");
    const avatar = node("span", "mt-avatar", initials(title));
    avatar.dataset.tone = "0";
    head.appendChild(avatar);
    const titleBox = node("div", "adm-details__title");
    titleBox.appendChild(node("h3", "", title));
    if (subtitle) titleBox.appendChild(node("div", "adm-details__subtitle", subtitle));
    if (badge) titleBox.appendChild(node("span", "adm-details__badge", badge));
    head.appendChild(titleBox);
    pane.appendChild(head);
  }

  function detailSection(pane, title, fields) {
    const section = node("section", "adm-details__section");
    section.appendChild(node("h4", "", title));
    for (const [label, value] of fields) {
      const row = node("div", "adm-details__field");
      row.append(node("div", "adm-details__label", label), node("div", "adm-details__value", text(value)));
      section.appendChild(row);
    }
    pane.appendChild(section);
  }

  function buildMetrics(metrics) {
    const grid = node("div", "adm-metrics");
    for (const [label, value, hint] of metrics) {
      const card = node("div", "adm-metric");
      card.append(node("div", "adm-metric__label", label), node("div", "adm-metric__value", text(value)));
      if (hint) card.appendChild(node("div", "adm-metric__hint", hint));
      grid.appendChild(card);
    }
    return grid;
  }

  function statusPanel(title, rows) {
    const panel = node("section", "adm-statuspanel");
    panel.appendChild(node("h2", "", title));
    for (const [label, value, level] of rows) {
      const row = node("div", "adm-statusrow");
      row.appendChild(node("span", "", label));
      const box = node("span", "adm-statusrow__value");
      box.append(node("span", `adm-statusdot${level === "warn" ? " adm-statusdot--warn" : level === "bad" ? " adm-statusdot--bad" : ""}`), node("span", "", text(value)));
      row.appendChild(box);
      panel.appendChild(row);
    }
    return panel;
  }

  function section(title) {
    const wrap = node("section", "adm-section");
    wrap.appendChild(node("h3", "adm-section__title", title));
    return wrap;
  }

  function field(form, labelText, control, help) {
    const row = node("div", "adm-field");
    const label = node("label", "adm-field__label", labelText);
    control.id = `adm-field-${Math.random().toString(36).slice(2)}`;
    label.htmlFor = control.id;
    const box = node("div", "adm-field__control");
    box.appendChild(control);
    if (help) box.appendChild(node("div", "adm-field__help", help));
    row.append(label, box);
    form.appendChild(row);
    return control;
  }

  // A labelled checkbox row in the shared mt-check style; returns the input.
  function checkbox(form, labelText, checked) {
    const row = node("div", "adm-field");
    const box = node("div", "adm-field__control");
    const label = node("label", "mt-check");
    const control = document.createElement("input");
    control.type = "checkbox";
    control.checked = Boolean(checked);
    label.append(control, document.createTextNode(labelText));
    box.appendChild(label);
    row.append(node("span", "adm-field__label", ""), box);
    form.appendChild(row);
    return control;
  }

  function input(type, value) {
    const control = document.createElement("input");
    control.className = "mt-input";
    control.type = type;
    if (value !== undefined) control.value = String(value);
    return control;
  }

  function textarea(placeholder) {
    const control = document.createElement("textarea");
    control.className = "mt-textarea adm-pem";
    control.placeholder = placeholder;
    control.spellcheck = false;
    return control;
  }

  // ---- Pages ---------------------------------------------------------------

  async function loadDashboard(main) {
    const [status, thresholds] = await Promise.all([
      api("/status"),
      api("/status/thresholds").catch((error) => (error.notConfigured ? null : Promise.reject(error))),
    ]);
    const queue = status.queue || {};
    main.appendChild(
      buildMetrics([
        ["Queued messages", queue.messages],
        ["Deferred", queue.deferred],
        ["Failed", queue.failed],
        ["Oldest message", queue.oldest_age_seconds ? fmtDuration(queue.oldest_age_seconds) : "-"],
      ])
    );
    if (thresholds) main.appendChild(thresholdPanel(thresholds));
    const grid = node("div", "adm-dashboard");
    const cards = [
      ["mail flow", [["mailflow/queue", "Mail queue"], ["protection/quarantine", "Quarantine"]]],
      ["monitoring", [["reporting/status", "Server status"], ["servers/haraka", "SMTP status"], ["servers/connections", "Connections"]]],
      ["configuration", [["reporting/mailboxusage", "Mailbox quotas"], ["servers/certificates", "TLS certificate"], ["servers/redis", "Redis"]]],
    ];
    for (const [title, links] of cards) {
      const card = node("section", "adm-card");
      card.appendChild(node("h2", "", title));
      const list = document.createElement("ul");
      for (const [target, label] of links) {
        const item = document.createElement("li");
        const anchor = node("a", "", label);
        anchor.href = `#/${target}`;
        item.appendChild(anchor);
        list.appendChild(item);
      }
      card.appendChild(list);
      grid.appendChild(card);
    }
    main.appendChild(grid);
  }

  function thresholdPanel(report) {
    const rows = [["Overall", report.healthy ? "healthy" : "attention required", report.healthy ? "ok" : "bad"]];
    if (report.incomplete) rows.push(["Data", "incomplete snapshot", "warn"]);
    for (const breach of report.breaches || []) {
      rows.push([breach.metric, `${breach.observed} (limit ${breach.limit})`, "bad"]);
    }
    return statusPanel("monitoring thresholds", rows);
  }

  async function loadQueue(main) {
    const data = await api("/queue");
    const rows = (data.jobs || []).map((job) => ({
      id: job.id,
      state: job.state,
      attempts: job.attempts,
      sender: job.sender || "<>",
      recipients: (job.recipients || []).map((recipient) => recipient.address).join(", "),
      size: fmtBytes(job.payload_bytes),
      next: fmtTime(job.next_attempt_at),
      job,
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const retry = async () => {
      const row = selected();
      if (!row) return toast("Select a message first.", "warning");
      try {
        await api(`/queue/${encodeURIComponent(row.id)}/retry`, "POST");
        toast("Delivery retry scheduled.");
        render();
      } catch (error) {
        handleError(error);
      }
    };
    const remove = () => {
      const row = selected();
      if (!row) return toast("Select a message first.", "warning");
      showConfirm("Remove queued message?", `Message ${row.id} is removed from the queue and will not be delivered.`, "Remove", async () => {
        try {
          await api(`/queue/${encodeURIComponent(row.id)}`, "DELETE");
          state.selectedId = null;
          toast("Message removed from the queue.");
          render();
        } catch (error) {
          handleError(error);
          return false;
        }
      });
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          { label: "Retry now", icon: "Send", run: retry },
          {
            label: "Retry all",
            icon: "SendMirrored",
            run: async () => {
              try {
                const result = await api("/queue/retry-all", "POST");
                toast(`${result.retried} message(s) will be retried now.`);
                render();
              } catch (error) {
                handleError(error);
              }
            },
          },
          { label: "Remove", icon: "Delete", run: remove },
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "id", label: "ID", width: "18%" },
        { key: "state", label: "State", width: "10%", status: true },
        { key: "attempts", label: "Attempts", width: "8%" },
        { key: "sender", label: "Sender", width: "20%" },
        { key: "recipients", label: "Recipients" },
        { key: "size", label: "Size", width: "8%" },
        { key: "next", label: "Next attempt", width: "16%" },
      ],
      rows,
      (row, pane) => queueDetail(row, pane)
    );
    if (data.truncated || data.skipped) {
      view.status.appendChild(node("span", "", `${data.truncated ? "List truncated. " : ""}${data.skipped ? `${data.skipped} unreadable entries skipped.` : ""}`));
    }
    main.appendChild(view.element);
  }

  async function queueDetail(row, pane) {
    let job = row.job;
    try {
      job = await api(`/queue/${encodeURIComponent(row.id)}`);
    } catch (error) {
      if (error.status === 401) return handleError(error);
    }
    if (String(state.selectedId) !== String(row.id)) return;
    pane.textContent = "";
    detailHead(pane, job.sender || "<>", job.id, job.state);
    detailSection(pane, "message", [
      ["State", job.state],
      ["Attempts", job.attempts],
      ["Size", fmtBytes(job.payload_bytes)],
      ["Created", fmtTime(job.created_at)],
      ["Next attempt", fmtTime(job.next_attempt_at)],
      ["Expires", fmtTime(job.expires_at)],
    ]);
    detailSection(
      pane,
      "recipients",
      (job.recipients || []).map((recipient) => [recipient.address, recipient.status ? `${recipient.outcome}: ${recipient.status}` : recipient.outcome])
    );
  }

  async function loadQuarantine(main) {
    const data = await api("/quarantine");
    const rows = (data.messages || []).map((held) => ({
      id: held.id,
      from: held.sender,
      to: held.recipients.join(", "),
      subject: held.subject || "(no subject)",
      score: held.score == null ? "-" : held.score.toFixed(1),
      held: fmtTime(held.held_at),
      expires: fmtTime(held.expires_at),
      held_message: held,
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const act = (verb, title, text, label, method, path) => () => {
      const row = selected();
      if (!row) return toast("Select a message first.", "warning");
      showConfirm(title, text(row), label, async () => {
        try {
          await api(path(row), method);
          state.selectedId = null;
          toast(`Message ${verb}.`);
          render();
        } catch (error) {
          handleError(error);
          return false;
        }
      }, method === "DELETE");
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          {
            label: "Release",
            icon: "MailForward",
            run: act("released", "Release message?", (row) => `The message is delivered to ${row.to}.`, "Release", "POST", (row) => `/quarantine/${encodeURIComponent(row.id)}/release`),
          },
          {
            label: "Delete",
            icon: "Delete",
            run: act("deleted", "Delete held message?", (row) => `"${row.subject}" is deleted permanently.`, "Delete", "DELETE", (row) => `/quarantine/${encodeURIComponent(row.id)}`),
          },
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "from", label: "From", width: "22%" },
        { key: "to", label: "To", width: "22%" },
        { key: "subject", label: "Subject", width: "28%" },
        { key: "score", label: "Score", width: "8%" },
        { key: "held", label: "Held" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.subject, row.from, `score ${row.score}`);
        detailSection(pane, "held message", [
          ["From", row.from],
          ["To", row.to],
          ["Spam score", row.score],
          ["Held", row.held],
          ["Expires", row.expires],
          ["ID", row.id],
        ]);
      }
    );
    main.appendChild(view.element);
  }

  async function loadRules(main) {
    const data = await api("/rules");
    const describe = (items) =>
      items.map((item) => Object.entries(item).map(([key, value]) => (key === "type" ? value : `${key}=${Array.isArray(value) ? value.join(",") : value}`)).join(" ")).join("; ");
    const rows = (data.rules || []).map((rule) => ({
      id: rule.id,
      name: rule.name,
      priority: rule.priority,
      direction: rule.applies_to,
      state: rule.enabled ? "enabled" : "disabled",
      rule,
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const remove = () => {
      const row = selected();
      if (!row) return toast("Select a rule first.", "warning");
      showConfirm("Delete rule?", `Rule "${row.name}" is deleted.`, "Delete", async () => {
        try {
          await api(`/rules/${row.id}`, "DELETE");
          state.selectedId = null;
          toast("Rule deleted.");
          render();
        } catch (error) {
          handleError(error);
          return false;
        }
      });
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          { label: "New", icon: "Add", run: () => ruleDialog() },
          { label: "Edit", icon: "Edit", run: () => (selected() ? ruleDialog(selected().rule) : toast("Select a rule first.", "warning")) },
          { label: "Delete", icon: "Delete", run: remove },
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "priority", label: "Priority", width: "10%" },
        { key: "name", label: "Name", width: "45%" },
        { key: "direction", label: "Applies to", width: "20%" },
        { key: "state", label: "State", status: true },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.name, `priority ${row.priority}`, row.state);
        detailSection(pane, "rule", [
          ["Applies to", row.direction],
          ["If all of", describe(row.rule.conditions)],
          ["Then", describe(row.rule.actions)],
          ["Stop after match", row.rule.stop ? "Yes" : "No"],
        ]);
      }
    );
    main.appendChild(view.element);
  }

  function ruleDialog(rule) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const name = field(wrapper, "Name", input("text", rule ? rule.name : ""));
    const priority = field(wrapper, "Priority", input("number", rule ? rule.priority : 100), "Lower runs first.");
    const direction = document.createElement("select");
    direction.className = "mt-select";
    for (const [value, label] of [["inbound", "Inbound (MX)"], ["outbound", "Outbound (submission)"], ["all", "Both"]]) {
      const option = node("option", "", label);
      option.value = value;
      option.selected = rule ? rule.applies_to === value : value === "inbound";
      direction.appendChild(option);
    }
    field(wrapper, "Applies to", direction);
    const conditions = field(
      wrapper,
      "Conditions (all must match)",
      textarea('[{"type":"attachment_extension","extensions":["exe","js"]}]'),
      "JSON list. Types: sender/recipient {value: @domain or address}, subject_contains {value}, header_contains {name, value}, attachment_extension {extensions}, size_over {bytes}."
    );
    conditions.value = JSON.stringify(rule ? rule.conditions : [], null, 1);
    const actions = field(
      wrapper,
      "Actions",
      textarea('[{"type":"reject","message":"Executable attachments are not accepted"}]'),
      "JSON list. Types: reject {message}, add_header {name, value}, redirect {to: [..]}, add_recipient {to: [..]}, quarantine, junk."
    );
    actions.value = JSON.stringify(rule ? rule.actions : [], null, 1);
    const enabled = checkbox(wrapper, "Enabled", rule ? rule.enabled : true);
    const stop = checkbox(wrapper, "Stop processing more rules after this one", rule ? rule.stop : false);
    showDialog({
      title: rule ? `Edit ${rule.name}` : "New rule",
      body: wrapper,
      confirmLabel: "Save",
      onConfirm: async () => {
        let body;
        try {
          body = {
            name: name.value.trim(),
            priority: Number(priority.value),
            applies_to: direction.value,
            conditions: JSON.parse(conditions.value || "[]"),
            actions: JSON.parse(actions.value || "[]"),
            enabled: enabled.checked,
            stop: stop.checked,
          };
        } catch {
          toast("Conditions and actions must be valid JSON lists.", "warning");
          return false;
        }
        try {
          await api(rule ? `/rules/${rule.id}` : "/rules", rule ? "PUT" : "POST", body);
          toast("Rule saved.");
          render();
          return true;
        } catch (error) {
          handleError(error);
          return false;
        }
      },
    });
  }

  async function loadLists(main) {
    const data = await api("/lists");
    const rows = (data.entries || []).map((entry) => ({
      id: entry.id,
      scope: entry.owner || "everyone",
      kind: entry.kind,
      pattern: entry.pattern,
      entry,
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const remove = () => {
      const row = selected();
      if (!row) return toast("Select an entry first.", "warning");
      showConfirm("Remove entry?", `${row.kind} ${row.pattern} for ${row.scope} is removed.`, "Remove", async () => {
        try {
          await api(`/lists/${row.id}`, "DELETE");
          state.selectedId = null;
          toast("Entry removed.");
          render();
        } catch (error) {
          handleError(error);
          return false;
        }
      });
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          { label: "New", icon: "Add", run: listDialog },
          { label: "Remove", icon: "Delete", run: remove },
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "scope", label: "Applies to", width: "35%" },
        { key: "kind", label: "Action", width: "15%", status: true },
        { key: "pattern", label: "IP, domain or sender" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.pattern, row.scope, row.kind);
        detailSection(pane, "effect", [
          ["Applies to", row.scope === "everyone" ? "All inbound mail (checked at MAIL FROM)" : `Mail delivered to ${row.scope}`],
          [
            "Effect",
            row.scope === "everyone"
              ? row.kind === "block" ? "Rejected with 550" : "Skips spam scoring (virus scan still runs)"
              : row.kind === "block" ? "Delivered to Junk" : "Never delivered to Junk",
          ],
        ]);
      }
    );
    main.appendChild(view.element);
  }

  function listDialog() {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const owner = field(wrapper, "Mailbox", input("email", ""), "Leave empty for an admin-wide entry; a mailbox address makes it that user's safe/blocked sender.");
    const kind = document.createElement("select");
    kind.className = "mt-select";
    for (const [value, label] of [["block", "Block"], ["allow", "Allow"]]) {
      const option = node("option", "", label);
      option.value = value;
      kind.appendChild(option);
    }
    field(wrapper, "Action", kind);
    const pattern = field(wrapper, "IP, domain or sender", input("text", ""), "192.0.2.0/24, example.com (includes subdomains) or name@example.com. IP entries are admin-wide only.");
    showDialog({
      title: "New list entry",
      body: wrapper,
      confirmLabel: "Add",
      onConfirm: async () => {
        if (!pattern.value.trim()) {
          toast("Enter an IP, domain or sender.", "warning");
          return false;
        }
        try {
          await api("/lists", "POST", { owner: owner.value.trim(), kind: kind.value, pattern: pattern.value.trim() });
          toast("Entry added.");
          render();
          return true;
        } catch (error) {
          handleError(error);
          return false;
        }
      },
    });
  }

  async function loadSpamFilter(main) {
    const current = await api("/antispam");
    const form = node("form", "adm-form");
    form.addEventListener("submit", (event) => event.preventDefault());
    form.appendChild(node("div", "adm-form__notice", "Inbound mail is scored by rspamd. A message at or above a level gets that action; the highest level reached wins. rspamd's own reject and greylist decisions always apply."));
    const part = node("div", "adm-form__section");
    part.appendChild(node("h3", "", "actions by score"));
    const number = (value) => {
      const control = input("number", value);
      control.step = "0.5";
      return control;
    };
    const tag = field(part, "Tag from score", number(current.tag_score), "Adds X-Spam: Yes; the message stays in the inbox.");
    const junk = field(part, "Junk folder from score", number(current.junk_score), "Delivered to the recipient's Junk folder unless their own filter rule decides otherwise.");
    const quarantine = field(part, "Quarantine from score", number(current.quarantine_score ?? ""), "Held for review instead of delivered; leave empty to turn quarantine off.");
    const reject = field(part, "Reject from score", number(current.reject_score), "Refused at SMTP with 554; the sender gets a bounce.");
    form.appendChild(part);
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Save", "mt-btn mt-btn--primary", async () => {
        const body = {
          tag_score: Number(tag.value),
          junk_score: Number(junk.value),
          quarantine_score: quarantine.value.trim() === "" ? null : Number(quarantine.value),
          reject_score: Number(reject.value),
        };
        const q = body.quarantine_score ?? body.junk_score;
        if (!(body.tag_score <= body.junk_score && body.junk_score <= q && q <= body.reject_score)) {
          return toast("Levels must rise: tag, Junk, quarantine, then reject.", "warning");
        }
        try {
          await api("/antispam", "PUT", body);
          toast("Spam filter saved.");
        } catch (error) {
          handleError(error);
        }
      })
    );
    form.appendChild(actions);
    main.appendChild(form);
  }

  async function loadDkim(main) {
    const data = await api("/dkim");
    const rows = (data.keys || []).map((key) => ({ id: key.domain, domain: key.domain, selector: key.selector, algorithm: key.algorithm, state: key.pending ? "rotation pending" : "active", key }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const remove = () => {
      const row = selected();
      if (!row) return toast("Select a domain first.", "warning");
      showConfirm("Delete DKIM key?", `Mail from ${row.domain} is sent unsigned until a new key is generated. Remove the DNS record afterwards.`, "Delete", async () => {
        try {
          await api(`/dkim/${encodeURIComponent(row.domain)}`, "DELETE");
          state.selectedId = null;
          toast("DKIM key deleted.");
          render();
        } catch (error) {
          handleError(error);
          return false;
        }
      });
    };
    const activate = () => {
      const row = selected();
      if (!row || !row.key.pending) return toast("Select a domain with a pending key.", "warning");
      showConfirm("Activate new key?", `Mail from ${row.domain} is signed with selector ${row.key.pending.selector} from now on. Make sure its DNS record is published.`, "Activate", async () => {
        try {
          await api(`/dkim/${encodeURIComponent(row.domain)}/activate`, "POST");
          toast("New key active.");
          render();
        } catch (error) {
          handleError(error);
          return false;
        }
      });
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          { label: "New key", icon: "Add", run: () => dkimDialog(selected()) },
          { label: "Activate", icon: "CheckMark", run: activate },
          { label: "Delete", icon: "Delete", run: remove },
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "domain", label: "Domain", width: "40%" },
        { key: "selector", label: "Selector", width: "20%" },
        { key: "algorithm", label: "Algorithm", width: "20%" },
        { key: "state", label: "State", status: true },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.domain, `selector ${row.selector}`, row.algorithm);
        detailSection(pane, "DNS record (TXT)", [
          ["Name", row.key.dns_name],
          ["Value", row.key.dns_value],
        ]);
        if (row.key.pending) {
          detailSection(pane, "pending key: publish this record, then activate", [
            ["Name", row.key.pending.dns_name],
            ["Value", row.key.pending.dns_value],
          ]);
        }
        const actions = node("div", "adm-form__actions");
        actions.appendChild(
          button(row.key.pending ? "Copy pending record value" : "Copy record value", "mt-btn", async () => {
            try {
              await navigator.clipboard.writeText((row.key.pending || row.key).dns_value);
              toast("Record value copied.");
            } catch {
              toast("Copy failed; select the value manually.", "warning");
            }
          })
        );
        pane.appendChild(actions);
      }
    );
    main.appendChild(view.element);
  }

  async function loadDomains(main) {
    const data = await api("/domains");
    const rows = (data.domains || []).map((domain) => ({ id: domain.name, name: domain.name, state: domain.disabled ? "disabled" : "active", mailboxes: domain.mailboxes, catchAll: domain.catch_all || "-", domain }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const remove = () => {
      const row = selected();
      if (!row) return toast("Select a domain first.", "warning");
      showConfirm("Remove domain?", `${row.name} stops receiving mail. Domains with mailboxes cannot be removed.`, "Remove", async () => {
        try {
          await api(`/domains/${encodeURIComponent(row.name)}`, "DELETE");
          state.selectedId = null;
          toast("Domain removed.");
          render();
        } catch (error) {
          handleError(error);
          return false;
        }
      });
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          { label: "New", icon: "Add", run: () => domainDialog() },
          { label: "Edit", icon: "Edit", run: () => (selected() ? domainDialog(selected()) : toast("Select a domain first.", "warning")) },
          { label: "Remove", icon: "Delete", run: remove },
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "name", label: "Domain", width: "36%" },
        { key: "state", label: "State", width: "16%", status: true },
        { key: "mailboxes", label: "Mailboxes", width: "16%" },
        { key: "catchAll", label: "Catch-all" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.name, "accepted domain", row.state);
        detailSection(pane, "domain", [
          ["Mailboxes", row.mailboxes],
          ["Receives mail", row.domain.disabled ? "No" : "Yes"],
          ["Catch-all", row.domain.catch_all || "Off (unknown recipients are rejected)"],
        ]);
      }
    );
    main.appendChild(view.element);
  }

  function domainDialog(row) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const name = field(wrapper, "Domain", input("text", row ? row.name : ""));
    name.readOnly = Boolean(row);
    const disabled = checkbox(wrapper, "Disabled (reject mail for this domain)", row ? row.domain.disabled : false);
    const catchAll = field(wrapper, "Catch-all address", input("email", row ? row.domain.catch_all || "" : ""), "Mail to unknown addresses of this domain goes here. Leave empty to reject it.");
    showDialog({
      title: row ? `Edit ${row.name}` : "New accepted domain",
      body: wrapper,
      confirmLabel: "Save",
      onConfirm: async () => {
        if (!name.value.trim()) {
          toast("Enter a domain.", "warning");
          return false;
        }
        try {
          await api("/domains", "POST", { name: name.value.trim(), disabled: disabled.checked });
          const previous = row ? row.domain.catch_all || "" : "";
          if (catchAll.value.trim() !== previous) {
            await api(`/domains/${encodeURIComponent(name.value.trim().toLowerCase())}`, "PUT", { catch_all: catchAll.value.trim() });
          }
          toast("Domain saved.");
          render();
          return true;
        } catch (error) {
          handleError(error);
          return false;
        }
      },
    });
  }

  async function loadMailboxes(main) {
    const data = await api("/mailboxes");
    const rows = (data.mailboxes || []).map((box) => ({
      id: box.address,
      name: box.name || box.address.split("@")[0],
      address: box.address,
      type: box.redirect_only ? "forward only" : box.redirect_to ? "mailbox + forward" : "mailbox",
      state: box.disabled ? "disabled" : "active",
      box,
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const remove = () => {
      const row = selected();
      if (!row) return toast("Select a mailbox first.", "warning");
      showConfirm("Delete mailbox?", `${row.address} can no longer sign in or receive mail. Stored messages stay on disk.`, "Delete", async () => {
        try {
          await api(`/mailboxes/${encodeURIComponent(row.address)}`, "DELETE");
          state.selectedId = null;
          toast("Mailbox deleted.");
          render();
        } catch (error) {
          handleError(error);
          return false;
        }
      });
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          { label: "New", icon: "Add", run: () => mailboxDialog() },
          { label: "Edit", icon: "Edit", run: () => (selected() ? mailboxDialog(selected()) : toast("Select a mailbox first.", "warning")) },
          { label: "Delete", icon: "Delete", run: remove },
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "name", label: "Display name", width: "24%" },
        { key: "address", label: "Email address", width: "36%" },
        { key: "type", label: "Type", width: "20%" },
        { key: "state", label: "State", status: true },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.name, row.address, row.state);
        detailSection(pane, "mailbox", [
          ["Type", row.type],
          ["Forwards to", row.box.redirect_to || "-"],
          ["Domain admin", row.box.domain_admin ? "Yes" : "No"],
          ["Super admin", row.box.super_admin ? "Yes" : "No"],
          ["Password set", row.box.has_password ? "Yes" : "No"],
        ]);
      }
    );
    main.appendChild(view.element);
  }

  const SVG_NS = "http://www.w3.org/2000/svg";
  const CHART_COLORS = ["#0078d4", "#107c10", "#d83b01", "#8764b8", "#a4262c", "#008272"];

  function svg(tag, attributes) {
    const element = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attributes || {})) element.setAttribute(key, String(value));
    return element;
  }

  // Grouped bars, one group per day; values from the daily counters.
  function barChart(title, days, series) {
    const box = section(title);
    const width = 760;
    const height = 220;
    const pad = { left: 44, right: 12, top: 12, bottom: 36 };
    const max = Math.max(1, ...series.flatMap((s) => s.values));
    const groupWidth = (width - pad.left - pad.right) / Math.max(1, days.length);
    const barWidth = Math.max(2, (groupWidth - 6) / series.length);
    const chart = svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": title, class: "adm-chart" });
    for (let i = 0; i <= 4; i += 1) {
      const y = pad.top + ((height - pad.top - pad.bottom) * i) / 4;
      chart.appendChild(svg("line", { x1: pad.left, x2: width - pad.right, y1: y, y2: y, stroke: "#edebe9" }));
      const label = svg("text", { x: pad.left - 6, y: y + 4, "text-anchor": "end", "font-size": 10, fill: "#605e5c" });
      label.textContent = String(Math.round((max * (4 - i)) / 4));
      chart.appendChild(label);
    }
    days.forEach((day, d) => {
      const x0 = pad.left + d * groupWidth + 3;
      series.forEach((s, k) => {
        const value = s.values[d] || 0;
        const h = ((height - pad.top - pad.bottom) * value) / max;
        const bar = svg("rect", { x: x0 + k * barWidth, y: height - pad.bottom - h, width: barWidth - 1, height: h, fill: CHART_COLORS[k % CHART_COLORS.length] });
        const tip = svg("title");
        tip.textContent = `${day} ${s.label}: ${value}`;
        bar.appendChild(tip);
        chart.appendChild(bar);
      });
      const label = svg("text", { x: x0 + groupWidth / 2 - 3, y: height - pad.bottom + 14, "text-anchor": "middle", "font-size": 10, fill: "#605e5c" });
      label.textContent = day.slice(5);
      chart.appendChild(label);
    });
    box.appendChild(chart);
    const legend = node("div", "adm-chart__legend");
    series.forEach((s, k) => {
      const item = node("span", "adm-chart__key");
      const swatch = svg("svg", { width: 10, height: 10, "aria-hidden": "true" });
      swatch.appendChild(svg("rect", { width: 10, height: 10, fill: CHART_COLORS[k % CHART_COLORS.length] }));
      item.append(swatch, document.createTextNode(` ${s.label} (${s.values.reduce((a, b) => a + b, 0)})`));
      legend.appendChild(item);
    });
    box.appendChild(legend);
    return box;
  }

  async function loadOrganization(main) {
    const org = await api("/organization");
    const form = node("div", "adm-form");
    const name = field(form, "Organization name", input("text", org.name || ""), "Shown in the web mail header and on the quarantine page.");
    const support = field(form, "Help contact", input("text", org.support || ""), "An address or link users can contact for help.");
    const language = field(form, "Default language", input("text", org.language || ""), "For example de-AT or en-GB.");
    const timezone = field(form, "Time zone", input("text", org.timezone || ""), "For example Europe/Vienna.");
    const save = node("button", "mt-btn mt-btn--primary", "Save");
    save.type = "button";
    save.addEventListener("click", async () => {
      try {
        await api("/organization", "PUT", { name: name.value.trim(), support: support.value.trim(), language: language.value.trim(), timezone: timezone.value.trim() });
        toast("Organization settings saved.");
      } catch (error) {
        handleError(error);
      }
    });
    const actions = node("div", "adm-form__actions");
    actions.appendChild(save);
    form.appendChild(actions);
    main.appendChild(form);
  }

  const traceFilter = { sender: "", recipient: "", message_id: "", mailbox: "", days: "7" };

  async function loadTrace(main, mode) {
    const form = node("form", "adm-form adm-tracebar");
    const inputs = {};
    const add = (key, label, type) => {
      inputs[key] = field(form, label, input(type || "text", traceFilter[key]));
    };
    if (mode === "mailbox") {
      add("mailbox", "Mailbox", "email");
    } else {
      add("sender", "Sender", "email");
      add("recipient", "Recipient", "email");
      add("message_id", "Message-ID");
    }
    const days = document.createElement("select");
    days.className = "mt-select";
    for (const value of ["1", "7", "14", "30"]) {
      const option = node("option", "", `${value} day${value === "1" ? "" : "s"}`);
      option.value = value;
      option.selected = value === traceFilter.days;
      days.appendChild(option);
    }
    field(form, "Period", days);
    const search = node("button", "mt-btn mt-btn--primary", "Search");
    search.type = "submit";
    form.appendChild(search);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      for (const [key, control] of Object.entries(inputs)) traceFilter[key] = control.value.trim();
      traceFilter.days = days.value;
      render();
    });
    main.appendChild(form);

    const query = (params) => {
      const search = new URLSearchParams({ days: traceFilter.days, limit: "500" });
      for (const [key, value] of Object.entries(params)) if (value) search.set(key, value);
      return api(`/trace?${search}`);
    };
    let events = [];
    if (mode === "mailbox") {
      if (!traceFilter.mailbox) {
        main.appendChild(node("div", "adm-listempty", "Enter a mailbox to see its delivery reports."));
        return;
      }
      const [sent, received] = await Promise.all([query({ sender: traceFilter.mailbox }), query({ recipient: traceFilter.mailbox })]);
      const seen = new Set();
      for (const event of sent.events.concat(received.events)) {
        const key = `${event.at}|${event.event}|${event.message_id}|${event.recipients.join(",")}`;
        if (!seen.has(key)) {
          seen.add(key);
          events.push(event);
        }
      }
      events.sort((a, b) => b.at.localeCompare(a.at));
    } else {
      events = (await query({ sender: traceFilter.sender, recipient: traceFilter.recipient, message_id: traceFilter.message_id })).events;
    }
    const rows = events.map((event, index) => ({
      id: index,
      at: event.at.replace("T", " ").replace("Z", ""),
      state: event.event,
      direction: event.direction,
      sender: event.sender,
      recipients: event.recipients.join(", "),
      subject: event.subject || "(no subject)",
      event,
    }));
    const view = listView(
      [
        { key: "at", label: "Time (UTC)", width: "16%" },
        { key: "state", label: "Event", width: "11%", status: true },
        { key: "sender", label: "Sender", width: "22%" },
        { key: "recipients", label: "Recipients", width: "24%" },
        { key: "subject", label: "Subject" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.subject, `${row.direction} - ${row.state}`, row.state);
        detailSection(pane, "message", [
          ["Time (UTC)", row.at],
          ["Sender", row.sender],
          ["Recipients", row.recipients],
          ["Message-ID", row.event.message_id || "-"],
          ["Details", row.event.detail || "-"],
        ]);
        if (row.event.message_id) {
          const follow = node("button", "mt-btn", "Show every event of this message");
          follow.type = "button";
          follow.addEventListener("click", () => {
            traceFilter.sender = "";
            traceFilter.recipient = "";
            traceFilter.message_id = row.event.message_id;
            navigate("mailflow/messagetrace");
          });
          pane.appendChild(follow);
        }
      }
    );
    main.appendChild(view.element);
  }

  async function loadScanners(which, host) {
    const data = await api("/antispam/scanners");
    host.appendChild(toolbar([{ label: "Check again", icon: "Refresh", run: render }]));
    const scannerState = (scanner) => (!scanner.configured ? "not configured" : scanner.reachable === false ? "unreachable" : "active");
    const rows = which === "classifier"
      ? [
          ["Classifier", data.classifier, "ANTISPAM_CLASSIFIER_URL", data.classifier.configured ? "configured" : "-"],
          ["LLM second opinion", { configured: Boolean(data.classifier.llm) }, "ANTISPAM_LLM_URL", data.classifier.llm ? "configured" : "-"],
        ]
      : [
          ["ClamAV (viruses)", data.clamav, "CLAMAV_HOST / CLAMAV_PORT", data.clamav.version || data.clamav.endpoint || "-"],
          ["rspamd (spam score)", data.rspamd, "RSPAMD_HOST / RSPAMD_PORT", data.rspamd.endpoint || "-"],
        ];
    const table = rows.map(([name, scanner, setting, detail]) => ({ id: name, name, state: scannerState(scanner), setting, detail }));
    const view = listView(
      [
        { key: "name", label: "Scanner", width: "26%" },
        { key: "state", label: "State", width: "16%", status: true },
        { key: "setting", label: "Setting", width: "28%" },
        { key: "detail", label: "Details" },
      ],
      table,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.name, row.setting, row.state);
        detailSection(pane, "scanner", [["Details", row.detail], ["Configured by", row.setting]]);
      }
    );
    host.appendChild(view.element);
  }

  async function loadLogins(main) {
    const data = await api("/logins");
    const rows = (data.records || []).map((record, index) => ({
      id: index,
      at: record.at ? new Date(Number(record.at) * 1000).toLocaleString() : "-",
      state: record.outcome,
      service: record.service,
      user: record.user || "-",
      peer: record.peer || "-",
      tls: record.tls || "-",
    }));
    main.appendChild(toolbar([{ label: "Refresh", icon: "Refresh", run: render }], true, () => view.update()));
    const view = listView(
      [
        { key: "at", label: "Time", width: "22%" },
        { key: "state", label: "Result", width: "12%", status: true },
        { key: "service", label: "Service", width: "10%" },
        { key: "user", label: "User", width: "30%" },
        { key: "peer", label: "Client address" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.user, `${row.service} sign-in`, row.state);
        detailSection(pane, "attempt", [["Time", row.at], ["Client address", row.peer], ["Encrypted (TLS)", row.tls]]);
      }
    );
    main.appendChild(view.element);
  }

  async function loadTraffic(main) {
    const status = await api("/status");
    const buckets = (status.daily || []).slice().sort((a, b) => String(a.day).localeCompare(String(b.day)));
    main.appendChild(toolbar([{ label: "Refresh", icon: "Refresh", run: render }]));
    if (!buckets.length) {
      main.appendChild(node("div", "adm-listempty", "No traffic recorded yet."));
      return;
    }
    const days = buckets.map((b) => String(b.day));
    const series = (pairs) => pairs.map(([key, label]) => ({ label, values: buckets.map((b) => Number((b.values || {})[key] || 0)) }));
    main.appendChild(barChart("mail traffic", days, series([["smtp_messages", "received"], ["delivered", "delivered"], ["deferred", "deferred"], ["bounced", "bounced"]])));
    main.appendChild(barChart("spam and rejections", days, series([["smtp_spam", "spam"], ["quarantined", "quarantined"], ["smtp_rejected", "rejected"]])));
    main.appendChild(barChart("sign-ins", days, series([["auth_success", "successful"], ["auth_failure", "failed"]])));
    const top = await api("/trace/top?days=7").catch(() => null);
    if (top) {
      for (const [key, title] of [["senders", "top senders (7 days)"], ["recipients", "top recipients (7 days)"]]) {
        const box = section(title);
        box.appendChild(buildTable([{ key: "address", label: "Address" }, { key: "messages", label: "Messages", width: "20%" }], top[key]));
        if (!top[key].length) box.appendChild(node("div", "adm-listempty", "No messages recorded yet."));
        main.appendChild(box);
      }
    }
  }

  async function loadDnsHealth(main) {
    const data = await api("/domains");
    const domains = (data.domains || []).map((d) => d.name);
    if (!domains.length) {
      main.appendChild(node("p", "adm-hint", "Add an accepted domain first."));
      return;
    }
    const rows = [];
    for (const domain of domains) {
      try {
        const result = await api(`/dns-health?domain=${encodeURIComponent(domain)}`);
        for (const item of result.checks) {
          rows.push({
            id: `${domain}/${item.name}`,
            domain,
            check: item.name,
            state: item.status,
            detail: item.detail,
            records: item.records,
          });
        }
      } catch (error) {
        rows.push({ id: `${domain}/error`, domain, check: "lookup", state: "error", detail: error.message, records: [] });
      }
    }
    main.appendChild(toolbar([{ label: "Check again", icon: "Refresh", run: render }], true, () => view.update()));
    const view = listView(
      [
        { key: "domain", label: "Domain", width: "26%" },
        { key: "check", label: "Record", width: "12%" },
        { key: "state", label: "State", width: "12%", status: true },
        { key: "detail", label: "Finding" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, `${row.check} for ${row.domain}`, row.detail, row.state);
        detailSection(pane, "published records", row.records.length ? row.records.map((r, i) => [i === 0 ? "Found" : "", r]) : [["Found", "none"]]);
      }
    );
    main.appendChild(view.element);
  }

  async function loadAdmins(main) {
    const data = await api("/admins");
    const rows = (data.admins || []).map((admin) => ({
      id: admin.username,
      name: admin.username,
      state: admin.disabled ? "disabled" : "active",
      created: admin.created_at,
      lastLogin: admin.last_login_at || "never",
      admin,
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const need = (run) => () => (selected() ? run(selected()) : toast("Select an admin first.", "warning"));
    const save = async (body, done) => {
      try {
        await api("/admins", "POST", body);
        toast(done);
        render();
        return true;
      } catch (error) {
        handleError(error);
        return false;
      }
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          { label: "New", icon: "Add", run: () => adminDialog(null, save) },
          { label: "Reset password", icon: "Permissions", run: need((row) => adminDialog(row, save)) },
          {
            label: "Enable / disable",
            icon: "Blocked",
            run: need((row) => save({ username: row.id, disabled: !row.admin.disabled }, row.admin.disabled ? "Admin enabled." : "Admin disabled.")),
          },
          {
            label: "Delete",
            icon: "Delete",
            run: need((row) =>
              showConfirm("Delete admin?", `${row.id} can no longer sign in to the admin center.`, "Delete", async () => {
                try {
                  await api(`/admins/${encodeURIComponent(row.id)}`, "DELETE");
                  state.selectedId = null;
                  toast("Admin deleted.");
                  render();
                } catch (error) {
                  handleError(error);
                  return false;
                }
              })
            ),
          },
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "name", label: "Username", width: "30%" },
        { key: "state", label: "State", width: "16%", status: true },
        { key: "created", label: "Created", width: "27%" },
        { key: "lastLogin", label: "Last sign-in" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.name, "admin account", row.state);
        detailSection(pane, "account", [
          ["Created", row.created],
          ["Last sign-in", row.lastLogin],
        ]);
      }
    );
    main.appendChild(view.element);
  }

  function adminDialog(row, save) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const username = field(wrapper, "Username", input("text", row ? row.id : ""), "Lowercase letters, digits, dot, dash and underscore. Not an email address.");
    username.readOnly = Boolean(row);
    const password = field(wrapper, row ? "New password" : "Password", input("password", ""), "At least 12 characters.");
    password.autocomplete = "new-password";
    showDialog({
      title: row ? `Reset password for ${row.id}` : "New admin account",
      body: wrapper,
      confirmLabel: "Save",
      onConfirm: async () => {
        if (!username.value.trim() || !password.value) {
          toast("Enter a username and password.", "warning");
          return false;
        }
        const ok = await save({ username: username.value.trim(), password: password.value }, row ? "Password changed." : "Admin created.");
        password.value = "";
        return ok;
      },
    });
  }

  async function loadGroups(main) {
    const data = await api("/mailboxes");
    const rows = (data.mailboxes || [])
      .filter((box) => box.redirect_only)
      .map((box) => {
        const members = (box.redirect_to || "").split(",").map((m) => m.trim()).filter(Boolean);
        return {
          id: box.address,
          name: box.name || box.address.split("@")[0],
          address: box.address,
          type: members.length > 1 ? "distribution group" : "alias",
          members: members.length,
          state: box.disabled ? "disabled" : "active",
          box,
          list: members,
        };
      });
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const remove = () => {
      const row = selected();
      if (!row) return toast("Select an alias or group first.", "warning");
      showConfirm("Delete address?", `${row.address} stops receiving mail.`, "Delete", async () => {
        try {
          await api(`/mailboxes/${encodeURIComponent(row.address)}`, "DELETE");
          state.selectedId = null;
          toast("Address deleted.");
          render();
        } catch (error) {
          handleError(error);
          return false;
        }
      });
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          { label: "New", icon: "Add", run: () => groupDialog() },
          { label: "Edit", icon: "Edit", run: () => (selected() ? groupDialog(selected()) : toast("Select an alias or group first.", "warning")) },
          { label: "Delete", icon: "Delete", run: remove },
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "name", label: "Display name", width: "24%" },
        { key: "address", label: "Email address", width: "36%" },
        { key: "type", label: "Type", width: "20%" },
        { key: "members", label: "Members" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.name, row.address, row.state);
        detailSection(pane, row.type, row.list.map((member, index) => [index === 0 ? "Delivers to" : "", member]));
      }
    );
    main.appendChild(view.element);
  }

  function groupDialog(row) {
    const box = row ? row.box : {};
    const wrapper = node("div", "adm-form adm-form--dialog");
    const address = field(wrapper, "Email address", input("email", row ? row.address : ""));
    address.readOnly = Boolean(row);
    const name = field(wrapper, "Display name", input("text", box.name || ""));
    const members = document.createElement("textarea");
    members.className = "mt-textarea";
    members.rows = 6;
    members.value = row ? row.list.join("\n") : "";
    field(wrapper, "Delivers to", members, "One address per line. One address makes an alias, several a distribution group.");
    const disabled = checkbox(wrapper, "Disabled (reject mail to this address)", Boolean(box.disabled));
    showDialog({
      title: row ? `Edit ${row.address}` : "New alias or group",
      body: wrapper,
      confirmLabel: "Save",
      onConfirm: async () => {
        const list = members.value.split(/[\s,;]+/).map((m) => m.trim()).filter(Boolean);
        if (!address.value.trim() || !list.length) {
          toast("Enter the address and at least one member.", "warning");
          return false;
        }
        try {
          await api("/mailboxes", "POST", {
            address: address.value.trim(),
            name: name.value.trim(),
            disabled: disabled.checked,
            redirect_to: list.join(","),
            redirect_only: true,
          });
          toast("Saved.");
          render();
          return true;
        } catch (error) {
          handleError(error);
          return false;
        }
      },
    });
  }

  function mailboxDialog(row) {
    const box = row ? row.box : {};
    const wrapper = node("div", "adm-form adm-form--dialog");
    const address = field(wrapper, "Email address", input("email", row ? row.address : ""));
    address.readOnly = Boolean(row);
    const name = field(wrapper, "Display name", input("text", box.name || ""));
    const password = field(wrapper, row ? "New password" : "Password", input("password", ""), row ? "Leave empty to keep the current password." : "At least 12 characters.");
    password.autocomplete = "new-password";
    const forward = field(wrapper, "Forward to", input("text", box.redirect_to || ""), "Comma-separated addresses; leave empty for no forwarding.");
    const forwardOnly = checkbox(wrapper, "Forward only (no mailbox storage)", Boolean(box.redirect_only));
    const domainAdmin = checkbox(wrapper, "Domain administrator", Boolean(box.domain_admin));
    const disabled = checkbox(wrapper, "Disabled (no sign-in, no mail)", Boolean(box.disabled));
    showDialog({
      title: row ? `Edit ${row.address}` : "New mailbox",
      body: wrapper,
      confirmLabel: "Save",
      onConfirm: async () => {
        if (!address.value.trim()) {
          toast("Enter an email address.", "warning");
          return false;
        }
        const body = {
          address: address.value.trim(),
          name: name.value.trim(),
          disabled: disabled.checked,
          redirect_to: forward.value.trim(),
          redirect_only: forwardOnly.checked,
          domain_admin: domainAdmin.checked,
        };
        if (password.value) body.password = password.value;
        try {
          await api("/mailboxes", "POST", body);
          password.value = "";
          toast("Mailbox saved.");
          render();
          return true;
        } catch (error) {
          handleError(error);
          return false;
        }
      },
    });
  }

  function dkimDialog(row) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const domain = field(wrapper, "Domain", input("text", row ? row.domain : ""));
    domain.readOnly = Boolean(row);
    const bits = document.createElement("select");
    bits.className = "mt-select";
    for (const value of ["2048", "1024", "4096"]) {
      const option = node("option", "", `RSA ${value} bit`);
      option.value = value;
      bits.appendChild(option);
    }
    field(wrapper, "Key size", bits, "2048 bit fits most DNS providers; some need the value split into 255-character strings.");
    const selector = field(wrapper, "Selector", input("text", ""), "Leave empty for a dated selector. An existing key keeps signing until you activate the new one.");
    showDialog({
      title: row ? `New key for ${row.domain}` : "New DKIM key",
      body: wrapper,
      confirmLabel: "Generate",
      onConfirm: async () => {
        const name = domain.value.trim().toLowerCase();
        if (!name) {
          toast("Enter a domain.", "warning");
          return false;
        }
        const body = { bits: Number(bits.value) };
        if (selector.value.trim()) body.selector = selector.value.trim();
        try {
          const entry = await api(`/dkim/${encodeURIComponent(name)}`, "POST", body);
          state.selectedId = entry.domain;
          toast(entry.pending ? "New key staged. Publish its DNS record, then activate it." : "Key generated. Publish the DNS record shown in the details.");
          render();
          return true;
        } catch (error) {
          handleError(error);
          return false;
        }
      },
    });
  }

  async function loadQuota(main) {
    const data = await api("/quota");
    const usage = data.state || { users: [], domains: [] };
    const find = (list, key, name) => (list || []).find((entry) => String(entry[key]).toLowerCase() === String(name).toLowerCase());

    main.appendChild(
      toolbar([
        { label: "Refresh", icon: "Refresh", run: render },
        { label: "Add mailbox quota", icon: "Add", primary: true, run: () => quotaDialog("user") },
        { label: "Add domain quota", icon: "Add", run: () => quotaDialog("domain") },
        {
          label: "Recalculate usage",
          icon: "Sync",
          run: async () => {
            try {
              const summary = await api("/quota/refresh", "POST");
              toast(`Usage recalculated: ${summary.users} mailboxes, ${fmtBytes(summary.total_bytes)}.`);
              render();
            } catch (error) {
              handleError(error);
            }
          },
        },
      ])
    );
    if (data.state) main.appendChild(buildMetrics([["Total usage", fmtBytes(usage.total_bytes)], ["Warning threshold", `${data.warn_percent} %`]]));
    else main.appendChild(node("div", "adm-form__notice", "No usage has been calculated yet. Use \"Recalculate usage\" to scan the mail store."));

    const users = (data.users || []).map((user) => {
      const used = find(usage.users, "address", user.address);
      return { id: user.address, name: user.address, limit: fmtBytes(user.limit_bytes), used: used ? fmtBytes(used.used_bytes) : "-", state: used ? used.state : "-", limitBytes: user.limit_bytes };
    });
    const domains = (data.domains || []).map((domain) => {
      const used = find(usage.domains, "domain", domain.domain);
      return { id: domain.domain, name: domain.domain, limit: fmtBytes(domain.limit_bytes), used: used ? fmtBytes(used.used_bytes) : "-", mailboxes: used ? used.users : "-", state: used ? used.state : "-", limitBytes: domain.limit_bytes };
    });

    const actions = (kind, row) => {
      const box = node("div", "adm-details__more");
      box.append(
        button("Edit limit", "mt-btn", () => quotaDialog(kind, row)),
        button("Remove", "mt-btn mt-btn--danger", () =>
          showConfirm("Remove quota?", `The ${kind === "user" ? "mailbox" : "domain"} quota for ${row.name} is removed.`, "Remove", async () => {
            try {
              await api(`/quota/${kind}/${encodeURIComponent(row.name)}`, "DELETE");
              state.selectedId = null;
              toast("Quota removed.");
              render();
            } catch (error) {
              handleError(error);
              return false;
            }
          })
        )
      );
      return box;
    };

    const userSection = section("mailboxes");
    userSection.appendChild(
      listView(
        [
          { key: "name", label: "Mailbox" },
          { key: "limit", label: "Limit", width: "14%" },
          { key: "used", label: "Used", width: "14%" },
          { key: "state", label: "State", width: "12%", status: true },
        ],
        users,
        (row, pane) => {
          detailHead(pane, row.name, `Limit ${row.limit}`, row.state === "-" ? "" : row.state);
          detailSection(pane, "usage", [["Limit", row.limit], ["Used", row.used], ["State", row.state]]);
          pane.appendChild(actions("user", row));
        }
      ).element
    );
    main.appendChild(userSection);

    const domainSection = section("domains");
    domainSection.appendChild(
      listView(
        [
          { key: "name", label: "Domain" },
          { key: "limit", label: "Limit", width: "14%" },
          { key: "used", label: "Used", width: "14%" },
          { key: "mailboxes", label: "Mailboxes", width: "10%" },
          { key: "state", label: "State", width: "12%", status: true },
        ],
        domains,
        (row, pane) => {
          detailHead(pane, row.name, `Limit ${row.limit}`, row.state === "-" ? "" : row.state);
          detailSection(pane, "usage", [["Limit", row.limit], ["Used", row.used], ["Mailboxes", row.mailboxes], ["State", row.state]]);
          pane.appendChild(actions("domain", row));
        }
      ).element
    );
    main.appendChild(domainSection);

    const form = node("form", "adm-form");
    const warnSection = node("div", "adm-form__section");
    warnSection.appendChild(node("h3", "", "warning threshold"));
    const warn = field(warnSection, "Warn at (% of limit)", input("number", data.warn_percent), "Mailboxes above this share of their limit are reported as warning.");
    warn.min = "1";
    warn.max = "100";
    form.appendChild(warnSection);
    const formActions = node("div", "adm-form__actions");
    formActions.appendChild(
      button("Save", "mt-btn mt-btn--primary", async () => {
        try {
          await api("/quota/warn", "POST", { warn_percent: Number(warn.value) });
          toast("Warning threshold saved.");
          render();
        } catch (error) {
          handleError(error);
        }
      })
    );
    form.appendChild(formActions);
    form.addEventListener("submit", (event) => event.preventDefault());
    main.appendChild(form);
  }

  function quotaDialog(kind, row) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const name = field(wrapper, kind === "user" ? "Mailbox address" : "Domain", input(kind === "user" ? "email" : "text", row ? row.name : ""));
    name.readOnly = Boolean(row);
    const limit = field(wrapper, "Limit (MB)", input("number", row ? Math.round(row.limitBytes / 1048576) : ""), "0 is not allowed; remove the quota instead.");
    limit.min = "1";
    showDialog({
      title: row ? "Edit quota" : kind === "user" ? "Add mailbox quota" : "Add domain quota",
      body: wrapper,
      confirmLabel: "Save",
      onConfirm: async () => {
        const megabytes = Number(limit.value);
        if (!name.value.trim() || !Number.isFinite(megabytes) || megabytes <= 0) {
          toast("Enter a name and a positive limit.", "warning");
          return false;
        }
        const body = { limit_bytes: Math.round(megabytes * 1048576) };
        body[kind === "user" ? "address" : "domain"] = name.value.trim();
        try {
          await api(`/quota/${kind}`, "POST", body);
          toast("Quota saved.");
          render();
          return true;
        } catch (error) {
          handleError(error);
          return false;
        }
      },
    });
  }

  async function loadStatus(main) {
    const [status, thresholds] = await Promise.all([
      api("/status"),
      api("/status/thresholds").catch((error) => (error.notConfigured ? null : Promise.reject(error))),
    ]);
    const queue = status.queue || {};
    main.appendChild(toolbar([{ label: "Refresh", icon: "Refresh", run: render }]));
    main.appendChild(
      buildMetrics([
        ["Messages", queue.messages],
        ["Recipients", queue.recipients],
        ["Pending", queue.pending],
        ["Deferred", queue.deferred],
        ["Delivered", queue.delivered],
        ["Failed", queue.failed],
        ["Active", queue.active],
        ["Oldest", queue.oldest_age_seconds ? fmtDuration(queue.oldest_age_seconds) : "-"],
      ])
    );
    if (thresholds) {
      state.breaches = thresholds.breaches || [];
      updateBadge();
      main.appendChild(thresholdPanel(thresholds));
    }
    const daily = [];
    for (const bucket of status.daily || []) {
      for (const [counter, value] of Object.entries(bucket.values || {})) daily.push({ day: bucket.day, counter, value });
    }
    const dailySection = section("daily counters");
    dailySection.appendChild(buildTable([{ key: "day", label: "Day", width: "20%" }, { key: "counter", label: "Counter" }, { key: "value", label: "Value", width: "15%" }], daily));
    if (!daily.length) dailySection.appendChild(node("div", "adm-listempty", "No counters recorded yet."));
    main.appendChild(dailySection);

    const services = Object.entries(status.dovecot || {}).map(([service, data]) => ({
      service,
      open: data && data.open,
      peak: data && data.peak,
      counters: data && data.counters ? Object.entries(data.counters).map(([key, value]) => `${key}: ${value}`).join(", ") : "-",
    }));
    const serviceSection = section("services");
    serviceSection.appendChild(buildTable([{ key: "service", label: "Service", width: "15%" }, { key: "open", label: "Open", width: "10%" }, { key: "peak", label: "Peak", width: "10%" }, { key: "counters", label: "Counters" }], services));
    if (!services.length) serviceSection.appendChild(node("div", "adm-listempty", "No service counters available."));
    main.appendChild(serviceSection);
  }

  async function loadHaraka(main) {
    const data = await api("/status/haraka");
    main.appendChild(toolbar([{ label: "Refresh", icon: "Refresh", run: render }]));
    const scalars = [];
    const nested = [];
    for (const [key, value] of Object.entries(data || {})) {
      if (value !== null && typeof value === "object") nested.push([key, value]);
      else scalars.push([key, value]);
    }
    if (scalars.length) main.appendChild(statusPanel("summary", scalars.map(([key, value]) => [key, value, ""])));
    for (const [key, value] of nested) {
      const block = section(key);
      // textContent keeps the snapshot inert whatever it contains.
      block.appendChild(node("pre", "adm-pre", JSON.stringify(value, null, 2)));
      main.appendChild(block);
    }
  }

  async function loadConnections(main) {
    const data = await api("/diagnostics/connections");
    main.appendChild(toolbar([{ label: "Refresh", icon: "Refresh", run: render }], true, () => view.update()));
    const summaries = (data.summaries || []).map((summary) => ({
      service: summary.service,
      total: summary.total,
      tls: summary.tls,
      authenticated: summary.authenticated,
      unauthenticated: summary.unauthenticated,
      idle: fmtDuration(summary.oldest_idle_seconds),
    }));
    const summarySection = section("summary");
    summarySection.appendChild(
      buildTable(
        [
          { key: "service", label: "Service" },
          { key: "total", label: "Total" },
          { key: "tls", label: "TLS" },
          { key: "authenticated", label: "Authenticated" },
          { key: "unauthenticated", label: "Unauthenticated" },
          { key: "idle", label: "Oldest idle" },
        ],
        summaries
      )
    );
    main.appendChild(summarySection);
    const rows = (data.connections || []).map((connection, index) => ({
      id: index,
      service: connection.service,
      peer: connection.peer,
      tls: connection.tls,
      user: connection.authenticated || "-",
      state: connection.state,
      idle: fmtDuration(connection.idle_seconds),
    }));
    const listSection = section("connections");
    const view = listView(
      [
        { key: "service", label: "Service", width: "12%" },
        { key: "peer", label: "Peer" },
        { key: "tls", label: "TLS", width: "8%" },
        { key: "user", label: "User" },
        { key: "state", label: "State", width: "14%" },
        { key: "idle", label: "Idle", width: "10%" },
      ],
      rows
    );
    listSection.appendChild(view.element);
    main.appendChild(listSection);
  }

  async function loadCertificates(main) {
    const form = node("form", "adm-form");
    form.addEventListener("submit", (event) => event.preventDefault());
    const intro = node("div", "adm-form__intro", "Paste PEM data. The server validates the key pair, chain and validity before replacing any file; the TLS listeners reload the files without a restart.");
    form.appendChild(intro);
    const part = node("div", "adm-form__section");
    part.appendChild(node("h3", "", "certificate"));
    const cert = field(part, "Certificate", textarea("-----BEGIN CERTIFICATE-----"));
    const key = field(part, "Private key", textarea("-----BEGIN PRIVATE KEY-----"));
    const chain = field(part, "Chain (optional)", textarea("-----BEGIN CERTIFICATE-----"));
    const combinedWrap = node("label", "mt-check");
    const combined = document.createElement("input");
    combined.type = "checkbox";
    combinedWrap.append(combined, node("span", "", "Write leaf and chain into the certificate file"));
    field(part, "Combined file", combinedWrap, "Only allowed when no separate chain file is configured.");
    form.appendChild(part);
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Upload", "mt-btn mt-btn--primary", () => {
        if (!cert.value.trim() || !key.value.trim()) return toast("Certificate and private key are required.", "warning");
        showConfirm("Replace TLS certificate?", "The configured certificate and key files are overwritten. Mail clients see the new certificate after the next reload.", "Replace", async () => {
          const body = { cert_pem: cert.value, key_pem: key.value, combined: combined.checked };
          if (chain.value.trim()) body.chain_pem = chain.value;
          try {
            await api("/tls", "POST", body);
            key.value = "";
            toast("Certificate replaced.");
            return true;
          } catch (error) {
            handleError(error);
            return false;
          }
        });
      })
    );
    form.appendChild(actions);
    main.appendChild(form);
    // ACME is the single certificate writer when enabled; manual upload is off.
    if (await loadAcmePanel(main)) form.remove();
  }

  // ACME status is optional: without ACME_ENABLED the route is absent (404).
  async function loadAcmePanel(main) {
    let status;
    try {
      status = await api("/tls/acme");
    } catch (error) {
      if (!error.notConfigured) handleError(error);
      return false;
    }
    const panel = node("div", "adm-form");
    const part = node("div", "adm-form__section");
    part.appendChild(node("h3", "", "ACME / Let's Encrypt"));
    const row = (labelText, value) => {
      const line = node("div", "adm-field");
      const box = node("div", "adm-field__control");
      box.appendChild(node("span", "", value === null || value === undefined || value === "" ? "-" : String(value)));
      line.append(node("span", "adm-field__label", labelText), box);
      part.appendChild(line);
    };
    row("Challenge", status.provider ? `${status.challenge} (${status.provider})` : status.challenge);
    row("Domains", (status.domains || []).join(", "));
    row("Certificate valid until", status.not_after ? `${fmtTime(status.not_after)} (${status.days_remaining} days)` : "-");
    row("Renew before", `${status.renew_before_days} days`);
    row("Last attempt", fmtTime(status.last_attempt));
    row("Last result", status.running ? "running" : status.last_result);
    if (status.last_error) row("Last error", status.last_error);
    row("Next check", fmtTime(status.next_check));
    panel.appendChild(part);
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Renew now", "mt-btn mt-btn--primary", () => {
        showConfirm("Renew the certificate now?", "A new certificate is requested from the ACME CA even if the current one is still valid. Let's Encrypt limits duplicate certificates to 5 per week.", "Renew", async () => {
          try {
            await api("/tls/acme/renew", "POST");
            toast("Renewal started. Reload this page in a minute to see the result.");
            return true;
          } catch (error) {
            handleError(error);
            return false;
          }
        }, false);
      })
    );
    panel.appendChild(actions);
    main.appendChild(panel);
    return true;
  }

  async function loadRedis(main) {
    const form = node("form", "adm-form");
    form.addEventListener("submit", (event) => event.preventDefault());
    form.appendChild(node("div", "adm-form__notice", "Flushing is irreversible. Rate limits, greylisting and statistics stored in Redis start over."));
    const part = node("div", "adm-form__section");
    part.appendChild(node("h3", "", "flush"));
    const scope = document.createElement("select");
    scope.className = "mt-select";
    for (const [value, label] of [["all", "Whole database"], ["prefix", "Keys with prefix"]]) {
      const option = node("option", "", label);
      option.value = value;
      scope.appendChild(option);
    }
    field(part, "Scope", scope);
    const prefix = field(part, "Prefix", input("text", ""), "Required for the prefix scope, for example legacy:");
    form.appendChild(part);
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Flush", "mt-btn mt-btn--danger", () => {
        const body = { confirm: true, scope: scope.value };
        if (scope.value === "prefix") {
          if (!prefix.value.trim()) return toast("Enter a key prefix.", "warning");
          body.prefix = prefix.value.trim();
        }
        showConfirm("Flush Redis?", scope.value === "all" ? "All keys in the Redis database are deleted." : `All keys starting with "${body.prefix}" are deleted.`, "Flush", async () => {
          try {
            const result = await api("/redis/flush", "POST", body);
            toast(`Flushed ${text(result && result.scope)}: ${text(result && result.removed)} removed.`);
            return true;
          } catch (error) {
            handleError(error);
            return false;
          }
        });
      })
    );
    form.appendChild(actions);
    main.appendChild(form);
  }

  // ---- Rendering -----------------------------------------------------------

  let renderSeq = 0;

  async function render() {
    if (!session.token) return;
    const seq = ++renderSeq;
    renderNavigation();
    const title = pageTitle(state.route);
    el("adm-title").textContent = primaryForRoute(state.route).label;
    document.title = `${title} - Rmail admin center`;
    const main = el("adm-main");
    main.textContent = "";
    main.scrollTop = 0;
    const page = PAGES[state.route];
    main.appendChild(pageHead(title, page ? page.description : ""));
    const body = node("div", "adm-page");
    main.appendChild(body);
    if (!page) {
      body.appendChild(emptyPanel("Construction", "Not available yet", "This section has no backend in Rmail yet. It will appear here once the server supports it."));
      return;
    }
    body.appendChild(node("div", "adm-listempty", "Loading..."));
    const staging = node("div");
    try {
      await page.load(staging);
      if (seq !== renderSeq) return;
      body.replaceChildren(...staging.childNodes);
    } catch (error) {
      if (seq !== renderSeq) return;
      handleError(error, body);
    }
  }

  function showDialog({ title, body, confirmLabel, danger, onConfirm }) {
    const host = el("adm-dialog-host");
    host.textContent = "";
    const backdrop = node("div", "mt-dialog-backdrop");
    const dialog = node("div", "mt-dialog");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    const head = node("header", "mt-dialog__head");
    head.appendChild(node("h2", "mt-dialog__title", title));
    const close = button("", "mt-icon-btn", () => (host.textContent = ""));
    close.setAttribute("aria-label", "Close dialog");
    close.title = "Close dialog";
    close.appendChild(icon("ChromeClose"));
    head.appendChild(close);
    dialog.appendChild(head);
    const content = node("div", "mt-dialog__body");
    // Strings are always text, never markup.
    if (typeof body === "string") content.appendChild(node("p", "adm-dialog__text", body));
    else content.appendChild(body);
    dialog.appendChild(content);
    const foot = node("footer", "mt-dialog__foot");
    foot.appendChild(button("Cancel", "mt-btn", () => (host.textContent = "")));
    const confirm = button(confirmLabel || "OK", `mt-btn ${danger ? "mt-btn--danger" : "mt-btn--primary"}`, async () => {
      confirm.disabled = true;
      const result = await onConfirm?.();
      confirm.disabled = false;
      if (result === false) return;
      host.textContent = "";
    });
    foot.appendChild(confirm);
    dialog.appendChild(foot);
    backdrop.appendChild(dialog);
    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop) host.textContent = "";
    });
    host.appendChild(backdrop);
    window.setTimeout(() => dialog.querySelector("input:not([readonly]), button.mt-btn--primary, button.mt-btn--danger")?.focus(), 20);
  }

  function showConfirm(title, message, confirmLabel, onConfirm, danger = true) {
    showDialog({ title, body: message, confirmLabel, danger, onConfirm });
  }

  function openFlyout(anchor, items) {
    document.getElementById("adm-flyout")?.remove();
    const flyout = node("div", "mt-flyout");
    flyout.id = "adm-flyout";
    for (const item of items) {
      if (item.separator) {
        flyout.appendChild(node("div", "mt-flyout__sep"));
        continue;
      }
      const control = document.createElement(item.href ? "a" : "button");
      control.className = "mt-flyout__item";
      if (item.href) control.href = item.href;
      else control.type = "button";
      if (item.icon) control.appendChild(icon(item.icon));
      control.appendChild(node("span", "", item.label));
      control.addEventListener("click", () => {
        flyout.remove();
        item.action?.();
      });
      flyout.appendChild(control);
    }
    document.body.appendChild(flyout);
    const rect = anchor.getBoundingClientRect();
    const width = flyout.offsetWidth || 220;
    flyout.style.left = `${Math.max(6, Math.min(rect.left, window.innerWidth - width - 6))}px`;
    flyout.style.top = `${rect.bottom + 2}px`;
    window.setTimeout(() => {
      const closeOnOutside = (event) => {
        if (!flyout.contains(event.target) && event.target !== anchor) {
          flyout.remove();
          document.removeEventListener("pointerdown", closeOnOutside, true);
        }
      };
      document.addEventListener("pointerdown", closeOnOutside, true);
    }, 0);
  }

  function updateBadge() {
    const badge = el("adm-alert-badge");
    badge.textContent = String(state.breaches.length);
    badge.hidden = state.breaches.length === 0;
  }

  async function refreshAlerts() {
    try {
      const report = await api("/status/thresholds");
      state.breaches = report.breaches || [];
    } catch {
      state.breaches = [];
    }
    updateBadge();
  }

  // ---- Session -------------------------------------------------------------

  function renderChrome() {
    el("adm-tenant").textContent = window.location.hostname;
    el("adm-me-name").textContent = session.label;
    el("adm-me-avatar").textContent = initials(session.label) || "A";
  }

  function showLogin(message) {
    session.token = "";
    session.role = "";
    session.label = "";
    el("adm-dialog-host").textContent = "";
    document.getElementById("adm-flyout")?.remove();
    el("adm-main").textContent = "";
    const overlay = el("adm-login");
    overlay.hidden = false;
    el("adm-login-error").textContent = message || "";
    el("adm-login-password").value = "";
    window.setTimeout(() => el("adm-login-username").focus(), 20);
  }

  function enterApp(label) {
    session.label = label;
    el("adm-login").hidden = true;
    renderChrome();
    refreshAlerts();
    render();
  }

  async function login(event) {
    event.preventDefault();
    const error = el("adm-login-error");
    const submit = el("adm-login-submit");
    error.textContent = "";
    submit.disabled = true;
    try {
      const username = el("adm-login-username").value.trim();
      const password = el("adm-login-password").value;
      if (!username || !password) throw new ApiError(400, "Enter your admin user and password.", false);
      if (username.includes("@")) {
        throw new ApiError(400, "Admin users are separate from mailboxes; enter an admin user name, not an email address.", false);
      }
      const result = await api("/session", "POST", { username, password });
      session.token = result.token;
      session.role = result.role || "";
      el("adm-login-password").value = "";
      enterApp(result.username || username);
    } catch (failure) {
      if (failure.notConfigured || failure.status === 503) {
        error.textContent = `Admin sign-in is not available on this server. ${CREATE_ADMIN_HINT}`;
      } else if (failure.status === 401) {
        error.textContent = `The admin user or password was not accepted. ${CREATE_ADMIN_HINT}`;
      } else {
        error.textContent = failure.message;
      }
    } finally {
      submit.disabled = false;
    }
  }

  const CREATE_ADMIN_HINT = "If no admin exists yet, create one on the server with: rmail admin add <username>";

  async function signOut() {
    try {
      if (session.token) await api("/session", "DELETE");
    } catch {
      /* the session may already be gone; the local token is dropped anyway */
    }
    showLogin("You have signed out.");
  }

  function bindGlobal() {
    el("adm-login-form").addEventListener("submit", login);
    document.addEventListener("click", (event) => {
      const target = event.target.closest("[data-action]");
      if (!target) return;
      const action = target.dataset.action;
      if (action === "notifications") {
        const items = state.breaches.length
          ? state.breaches.map((breach) => ({ label: `${breach.metric}: ${breach.observed} (limit ${breach.limit})`, icon: "Warning", href: "#/reporting/status" }))
          : [{ label: "No monitoring alerts", icon: "CheckMark", href: "#/reporting/status" }];
        openFlyout(target, items);
      } else if (action === "help") {
        toast("Tip: / searches the current list; Escape closes menus and dialogs.");
      } else if (action === "settings") {
        openFlyout(target, [
          { label: document.body.classList.contains("adm-compact") ? "Normal table rows" : "Compact table rows", icon: "ColumnOptions", action: () => document.body.classList.toggle("adm-compact") },
          { separator: true },
          { label: "Open mail", icon: "Mail", href: "/web/" },
        ]);
      } else if (action === "me") {
        openFlyout(target, [
          { label: session.role ? `Role: ${session.role}` : "Signed in", icon: "Contact" },
          { separator: true },
          { label: "Sign out", icon: "SignOut", action: signOut },
        ]);
      }
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        document.getElementById("adm-flyout")?.remove();
        el("adm-dialog-host").textContent = "";
      }
      const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(event.target?.tagName);
      if (event.key === "/" && !typing) {
        event.preventDefault();
        document.querySelector(".adm-search input")?.focus();
      }
    });

    window.addEventListener("hashchange", () => {
      state.route = routeFromHash();
      state.search = "";
      state.selectedId = null;
      render();
    });
  }

  function init() {
    bindGlobal();
    state.route = routeFromHash();
    fetch("/version", { cache: "no-store" })
      .then((response) => (response.ok ? response.text() : ""))
      .then((version) => (el("adm-footer-version").textContent = version.trim()))
      .catch(() => {});
    showLogin("");
  }

  init();
})();
