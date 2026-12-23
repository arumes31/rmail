(() => {
  "use strict";

  // Rmail admin center. Every value shown comes from the authenticated admin
  // API; the bearer token lives only in this closure (never in web storage).
  const API = "/api/v1/admin";
  // Interface language (adm-i18n.js): English text is the key.
  const { t } = window.RmailI18n;

  const session = { token: "", role: "", label: "", domains: [] };

  // Pages a domain admin can use; the server refuses everything else anyway.
  const DOMAIN_PAGES = new Set([
    "recipients/mailboxes",
    "recipients/groups",
    "mailflow/accepteddomains",
    "mailflow/messagetrace",
    "mailflow/deliveryreports",
    "protection/quarantine",
    "reporting/mailboxusage",
  ]);
  const domainSession = () => session.role === "domain";
  const canWrite = () => session.role !== "viewer";

  const state = {
    route: "dashboard",
    selectedId: null,
    // Mailbox shown on the mailbox detail page (recipients/mailboxes).
    mailbox: null,
    search: "",
    breaches: [],
  };

  const el = (id) => document.getElementById(id);

  function icon(name) {
    const span = document.createElement("span");
    span.className = `icon icon--${name}`;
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
    const control = node("button", className, t(label));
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
    item.appendChild(node("span", "", t(message)));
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

  async function api(path, method = "GET", body, signal, retried = false) {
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
        signal,
      });
    } catch {
      throw new ApiError(0, "The server could not be reached.", false);
    }
    const data = await response.json().catch(() => null);
    // Destructive requests need the password proven in the last 5 minutes:
    // ask once, then send the request again.
    if (response.status === 403 && data && data.error === "reauth_required" && !retried) {
      if (await reauthDialog()) return api(path, method, body, signal, true);
      throw new ApiError(403, t("Not done: confirming with your password was cancelled."), false);
    }
    if (!response.ok) {
      const message = data && typeof data.error === "string" ? data.error : `HTTP ${response.status}`;
      const failure = new ApiError(response.status, message, response.status === 404 && !(data && data.error));
      failure.codeRequired = Boolean(data && data.code_required);
      failure.codeReused = Boolean(data && data.code_reused);
      throw failure;
    }
    return data;
  }

  async function apiRaw(path, method, body, contentType, retried = false) {
    const headers = { Accept: "application/json", "Content-Type": contentType };
    if (session.token) headers.Authorization = `Bearer ${session.token}`;
    let response;
    try {
      response = await fetch(API + path, {
        method,
        headers,
        body,
        credentials: "same-origin",
        cache: "no-store",
      });
    } catch {
      throw new ApiError(0, "The server could not be reached.", false);
    }
    const data = await response.json().catch(() => null);
    if (response.status === 403 && data && data.error === "reauth_required" && !retried) {
      if (await reauthDialog()) return apiRaw(path, method, body, contentType, true);
      throw new ApiError(403, t("Not done: confirming with your password was cancelled."), false);
    }
    if (!response.ok) {
      const message = data && typeof data.error === "string" ? data.error : `HTTP ${response.status}`;
      throw new ApiError(response.status, message, response.status === 404 && !(data && data.error));
    }
    return data;
  }

  // Step-up: resolves true once password (and code) are accepted, false on cancel.
  function reauthDialog() {
    return new Promise((resolve) => {
      const wrapper = node("div", "adm-form adm-form--dialog");
      wrapper.appendChild(node("p", "adm-dialog__text", t("This change needs your password again (at most every 5 minutes).")));
      const password = field(wrapper, "Password", input("password", ""));
      password.autocomplete = "current-password";
      const code = field(wrapper, "Authenticator code", input("text", ""), "Only when two-factor sign-in is on.");
      code.inputMode = "numeric";
      code.maxLength = 6;
      code.autocomplete = "one-time-code";
      showDialog({
        title: "Confirm it's you",
        body: wrapper,
        confirmLabel: "Continue",
        onConfirm: async () => {
          try {
            await api("/session/reauth", "POST", { password: password.value, code: code.value.trim() || undefined }, undefined, true);
            resolve(true);
            return true;
          } catch (error) {
            if (error.codeReused) toast(CODE_REUSED, "error");
            else if (error.status === 401 && !error.codeRequired) toast("The code or password was not accepted.", "error");
            else if (error.codeRequired) toast("Enter the code from your authenticator app.", "error");
            else handleError(error);
            return false;
          }
        },
        onClose: () => resolve(false),
        stack: true,
      });
      password.focus();
    });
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
    if (typeof value === "boolean") return t(value ? "yes" : "no");
    return String(value);
  }

  // ---- Navigation ----------------------------------------------------------

  // Settings pages: [section key in GET /settings, label, description].
  const SETTINGS_PAGES = [
    ["server", "server", "Host name and listeners."],
    ["dnsbl", "DNSBL", "DNS block lists checked for every inbound SMTP client."],
    ["srs", "SRS", "Sender rewriting, so forwarded mail still passes SPF at the receiver."],
    ["strictfrom", "sender ownership", "Which sender addresses a signed-in user may use."],
    ["cleaning", "cleaning", "How long logs, traces and removed mail are kept."],
    ["limits", "size limits", "Message and mailbox size limits."],
    ["privacy", "privacy", "What the message trace records."],
    ["badconnections", "bad connections", "Early talkers and the per-address karma score. Addresses at or below the defer threshold get 421 at connect until their score recovers or you clear it."],
    ["sieve", "Sieve", "Limits for users' mail filter scripts."],
    ["performance", "performance", "Delivery concurrency and timeouts."],
  ];

  // `load` marks pages wired to a real endpoint; everything else shows the
  // "not available yet" panel.
  const NAV = [
    { id: "dashboard", label: "overview", icon: "Home", page: "dashboard" },
    {
      id: "recipients", label: "recipients", icon: "People",
      children: [["recipients/mailboxes", "mailboxes"], ["recipients/groups", "aliases & groups"], ["recipients/migration", "migration"]],
    },
    {
      id: "permissions", label: "permissions", icon: "Permissions",
      children: [["permissions/adminroles", "admin accounts"], ["permissions/apitokens", "API tokens"], ["permissions/security", "security"], ["permissions/audit", "audit log"]],
    },
    {
      id: "organization", label: "organization", icon: "Org",
      children: [["organization/settings", "organization settings"], ["organization/sharing", "sharing"]],
    },
    {
      id: "protection", label: "protection", icon: "Shield",
      children: [["protection/quarantine", "quarantine"], ["protection/malware", "malware filter"], ["protection/spam", "spam filter"], ["protection/lists", "allow & block lists"], ["protection/llmantispam", "LLM antispam"], ["protection/dkim", "DKIM"], ["protection/dmarc", "DMARC reports"], ["protection/urls", "URL block list"]],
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
      children: [["reporting/traffic", "mail traffic"], ["reporting/logins", "sign-in log"], ["reporting/mailboxusage", "mailbox usage"], ["reporting/status", "server status"], ["reporting/alerts", "alerting"]],
    },
    {
      id: "servers", label: "servers", icon: "Server",
      children: [["servers/connections", "connections"], ["servers/certificates", "certificates"], ["servers/redis", "Redis"], ["servers/databases", "databases"], ["servers/backup", "backup"], ["servers/logs", "logs"], ["servers/dns", "DNS health"], ["servers/diagnostics", "DNS lookup"], ["servers/maintenance", "maintenance"]],
    },
    {
      id: "settings", label: "settings", icon: "Settings",
      children: SETTINGS_PAGES.map(([key, label]) => [`settings/${key}`, label]),
    },
  ];

  const PAGES = {
    dashboard: { title: "overview", description: "Health of the server at a glance. Each tile links to its page.", load: loadDashboard },
    "servers/maintenance": { title: "maintenance", description: "Maintenance mode for inbound SMTP, and reloads of rmail's own components.", load: loadMaintenance },
    "mailflow/queue": { title: "queue", description: "Messages waiting for outbound delivery.", load: loadQueue },
    "protection/quarantine": { title: "quarantine", description: "Messages held by the antispam policy.", load: loadQuarantine },
    "protection/dkim": { title: "DKIM", description: "Signing keys per domain and the DNS records to publish.", load: loadDkim },
    "protection/spam": { title: "spam filter", description: "Actions taken on the spam score of inbound mail.", load: loadSpamFilter },
    "mailflow/rules": { title: "rules", description: "Mail flow rules: conditions on sender, recipients, subject, headers, attachments or size, and the actions to take.", load: loadRules },
    "protection/lists": { title: "allow & block lists", description: "Admin-wide IP, domain and sender lists, and each mailbox's safe and blocked senders.", load: loadLists },
    "recipients/mailboxes": { title: "mailboxes", description: "User mailboxes, forwarding and access.", load: loadMailboxes },
    "organization/settings": { title: "organization settings", description: "Name, help contact, language and time zone shown to users.", load: loadOrganization },
    "organization/sharing": { title: "sharing", description: "Calendars and address books mailboxes share with each other. Users manage their own shares in the webmail.", load: loadSharing },
    "mailflow/messagetrace": { title: "message trace", description: "Find messages by sender, recipient or Message-ID and follow them from receipt to delivery (last 30 days).", load: (main) => loadTrace(main, "trace") },
    "mailflow/deliveryreports": { title: "delivery reports", description: "What happened to the messages a mailbox sent and received.", load: (main) => loadTrace(main, "mailbox") },
    "protection/malware": { title: "malware filter", description: "Virus and spam scanners checking inbound mail. Infected mail is rejected; a configured scanner that does not answer defers mail (451) instead of letting it through.", load: (main) => loadScanners("malware", main) },
    "protection/llmantispam": { title: "LLM antispam", description: "The optional local classifier and LLM second opinion (ANTISPAM_CLASSIFIER_URL, ANTISPAM_LLM_URL). It can only make handling stricter.", load: (main) => loadScanners("classifier", main) },
    "reporting/logins": { title: "sign-in log", description: "Recent IMAP and ManageSieve sign-ins and failed attempts (kept in memory since the last restart).", load: loadLogins },
    "reporting/traffic": { title: "mail traffic", description: "Messages in and out per hour and day, reject and virus rates, and the busiest senders and recipients (from the message trace, last 30 days).", load: loadTraffic },
    "reporting/alerts": { title: "alerting", description: "Notices by webhook and mail when the queue backs up, disk space runs low, the certificate is about to expire or a scanner stops answering.", load: loadAlerts },
    "servers/dns": { title: "DNS health", description: "The DNS records each accepted domain needs, compared with what other mail servers see, a health score, and the blocklist status of the server IPs.", load: loadDnsHealth },
    "mailflow/remotedomains": { title: "remote domains", description: "Whether automatic replies (out of office) and automatic forwarding may go to each outside domain. * is the default for all others; a forward that is not allowed stays in the inbox.", load: loadRemoteDomains },
    "mailflow/sendconnectors": { title: "send connectors", description: "Relay hosts (smarthosts) for outbound mail, per recipient domain or for all domains.", load: loadRelays },
    "servers/databases": { title: "databases", description: "Version of this server and the state of its PostgreSQL database.", load: loadDatabases },
    "permissions/apitokens": { title: "API tokens", description: "Bearer tokens for scripts and automation, with full or read-only admin rights; a token is shown only once.", load: loadTokens },
    "permissions/security": { title: "security", description: "Two-factor enforcement, the admin IP allowlist, sign-in lockout and security alerts.", load: loadSecurity },
    "permissions/audit": { title: "audit log", description: "Every admin change: who, what, when and from where.", load: loadAudit },
    "permissions/adminroles": { title: "admin accounts", description: "Accounts that can sign in to this admin center. They are separate from mailboxes.", load: loadAdmins },
    "recipients/migration": { title: "migration", description: "Copy mail from another IMAP server into a mailbox, folder by folder with flags. Running a job again copies only new mail.", load: loadMigration },
    "recipients/groups": { title: "aliases & groups", description: "Addresses without a mailbox that forward to one address (alias) or many (distribution group).", load: loadGroups },
    "mailflow/accepteddomains": { title: "accepted domains", description: "Domains this server receives mail for.", load: loadDomains },
    "reporting/mailboxusage": { title: "mailbox usage", description: "Storage quotas per mailbox and domain.", load: loadQuota },
    "reporting/status": { title: "server status", description: "Queue, daily counters, service connections and monitoring thresholds.", load: loadStatus },
    "servers/connections": { title: "connections", description: "Open client connections per service.", load: loadConnections },
    "servers/certificates": { title: "certificates", description: "The TLS certificate of the mail services: expiry, issuer, renewal and replacement.", load: loadCertificates },
    "protection/urls": { title: "URL block list", description: "Inbound mail with a link to one of these domains (or their subdomains) goes to Junk or is refused.", load: loadUrlPolicy },
    "protection/dmarc": { title: "DMARC reports", description: "Open an aggregate report (XML or .gz) that a receiving provider sent to your rua address, and see which servers sent mail as your domain and whether SPF and DKIM passed.", load: loadDmarc },
    "mobile/mailboxes": { title: "mobile device mailboxes", description: "Phones and tablets syncing mail over ActiveSync (server URL: https://<mail host>/Microsoft-Server-ActiveSync, user name = mail address).", load: loadDevices },
    "mobile/deviceaccess": { title: "mobile device access", description: "Block a device to stop it syncing, or remove its partnership so it starts over.", load: loadDevices },
    "servers/logs": { title: "logs", description: "Recent server log lines (sign-ins, delivery, errors). Kept in memory; docker logs and SYSLOG_TARGET keep the full history.", load: loadLogs },
    "servers/backup": { title: "backup", description: "Copies of mail, calendars, Sieve scripts, certificates, quarantine and DKIM keys in BACKUP_DIR. Each backup stores only new contents; the newest is verified weekly. The PostgreSQL database is not included; dump it with pg_dump. Mailboxes, folders and messages are restored below; a full restore: rmail backup restore <backup> <new data dir>, services stopped.", load: loadBackups },
    "servers/redis": { title: "Redis", description: "Flush cached Redis data.", load: loadRedis },
    "servers/diagnostics": { title: "DNS lookup", description: "MX, A/AAAA, SPF and DMARC of a domain, or the reverse DNS (PTR) of an IP address, as this server's resolver sees them.", load: loadDiagnostics },
  };
  for (const [key, label, description] of SETTINGS_PAGES) {
    PAGES[`settings/${key}`] = { title: label, description, load: (main) => loadSettings(main, key) };
  }

  function routeFromHash() {
    return window.location.hash.replace(/^#\/?/, "").trim() || "dashboard";
  }

  function navigate(route) {
    state.mailbox = null;
    if (routeFromHash() === route) render();
    else window.location.hash = `#/${route}`;
  }

  // The navigation this session may use (domain admins: their pages only).
  function visibleNav() {
    if (!domainSession()) return NAV;
    return NAV.map((item) => ({ ...item, children: (item.children || []).filter(([page]) => DOMAIN_PAGES.has(page)) })).filter((item) => item.children.length);
  }

  function primaryForRoute(route) {
    const first = route.split("/")[0];
    const nav = visibleNav();
    return nav.find((item) => item.id === first) || nav[0];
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
    for (const item of visibleNav()) {
      const control = button("", "adm-prinav__item", () => {
        state.search = "";
        navigate(item.page || item.children[0][0]);
      });
      if (item.id === primary.id) control.classList.add("is-selected");
      control.append(icon(item.icon), node("span", "", t(item.label)));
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
    panel.append(icon(iconName), node("div", "mt-empty__title", t(title)), node("p", "", t(message)));
    return panel;
  }

  function pageHead(title, description) {
    const head = node("div", "adm-pagehead");
    const textBox = node("div", "adm-pagehead__text");
    textBox.appendChild(node("h2", "", t(title)));
    if (description) textBox.appendChild(node("p", "", t(description)));
    head.appendChild(textBox);
    return head;
  }

  function toolbar(actions, withSearch, onSearch) {
    const bar = node("div", "adm-toolbar");
    for (const action of actions) {
      const control = button("", `adm-toolbar__action${action.primary ? " is-primary" : ""}`, action.run);
      control.append(icon(action.icon), node("span", "", t(action.label)));
      control.disabled = Boolean(action.disabled);
      bar.appendChild(control);
    }
    if (withSearch) {
      bar.appendChild(node("span", "adm-toolbar__sep"));
      const search = node("label", "adm-search");
      search.appendChild(icon("Search"));
      const input = document.createElement("input");
      input.type = "search";
      input.placeholder = t("Search");
      input.setAttribute("aria-label", t("Search the list"));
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
    if (/^(delivered|released|healthy|ok|yes|within|active)$/.test(word)) return "adm-grid__status--ok";
    if (/^(pending|deferred|warn|warning)$/.test(word)) return "adm-grid__status--warn";
    if (/^(failed|deleted|expired|exceeded|bad|breach)$/.test(word)) return "adm-grid__status--bad";
    // Quota use ("85 %"): warning from 80 %, bad from 95 %.
    const percent = /^(\d+) %$/.exec(word);
    if (percent) return Number(percent[1]) >= 95 ? "adm-grid__status--bad" : Number(percent[1]) >= 80 ? "adm-grid__status--warn" : "";
    return "";
  }

  // columns: [{ key, label, width?, status? }]; rows: plain objects of strings.
  // `checks` (optional): a Set of row ids, shown as a checkbox column.
  function buildTable(columns, rows, onSelect, checks) {
    const table = node("table", "adm-grid");
    const colgroup = document.createElement("colgroup");
    if (checks) {
      const col = document.createElement("col");
      col.style.width = "36px";
      colgroup.appendChild(col);
    }
    for (const column of columns) {
      const col = document.createElement("col");
      if (column.width) col.style.width = column.width;
      colgroup.appendChild(col);
    }
    table.appendChild(colgroup);
    const head = document.createElement("thead");
    const headRow = document.createElement("tr");
    const boxes = [];
    if (checks) {
      const all = document.createElement("input");
      all.type = "checkbox";
      all.setAttribute("aria-label", t("Select all"));
      all.checked = rows.length > 0 && rows.every((row) => checks.has(row.id));
      all.addEventListener("change", () => {
        for (const row of rows) all.checked ? checks.add(row.id) : checks.delete(row.id);
        for (const box of boxes) box.checked = all.checked;
      });
      const th = node("th");
      th.appendChild(all);
      headRow.appendChild(th);
    }
    for (const column of columns) headRow.appendChild(node("th", "", t(column.label)));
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
      if (checks) {
        const td = document.createElement("td");
        const box = document.createElement("input");
        box.type = "checkbox";
        box.checked = checks.has(row.id);
        box.setAttribute("aria-label", t("Select {name}", { name: row.address || row.name || row.id }));
        box.addEventListener("click", (event) => event.stopPropagation());
        box.addEventListener("change", () => (box.checked ? checks.add(row.id) : checks.delete(row.id)));
        boxes.push(box);
        td.appendChild(box);
        tr.appendChild(td);
      }
      for (const column of columns) {
        const td = document.createElement("td");
        const value = text(row[column.key]);
        // Status words are fixed English values: colour by the value, show the translation.
        if (column.status) td.appendChild(node("span", `adm-grid__status ${statusClass(value)}`, t(value)));
        else td.textContent = value;
        td.title = column.status ? t(value) : value;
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
  function listView(columns, rows, renderDetail, checks) {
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
      if (!row) detail.appendChild(node("div", "adm-details__empty", t("Select an item to view its details.")));
      else renderDetail(row, detail);
    }

    function update() {
      const visible = rows.filter(matchesSearch);
      tableHost.textContent = "";
      if (!visible.length) {
        tableHost.appendChild(node("div", "adm-listempty", t(rows.length ? "No items match the current filter." : "There are no items to show.")));
      } else {
        tableHost.appendChild(
          buildTable(columns, visible, renderDetail ? (row) => {
            state.selectedId = row.id;
            update();
            showDetail();
          } : null, checks)
        );
      }
      count.textContent = t("Showing {visible} of {total} items", { visible: visible.length, total: rows.length });
    }

    update();
    showDetail();
    return { element: master, update, status, showDetail };
  }

  function detailHead(pane, title, subtitle, badge) {
    const head = node("div", "adm-details__head");
    const avatar = node("span", "mt-avatar", initials(title));
    avatar.dataset.tone = "0";
    head.appendChild(avatar);
    const titleBox = node("div", "adm-details__title");
    titleBox.appendChild(node("h3", "", title));
    if (subtitle) titleBox.appendChild(node("div", "adm-details__subtitle", subtitle));
    if (badge) titleBox.appendChild(node("span", "adm-details__badge", t(badge)));
    head.appendChild(titleBox);
    pane.appendChild(head);
  }

  function detailSection(pane, title, fields) {
    const section = node("section", "adm-details__section");
    section.appendChild(node("h4", "", t(title)));
    for (const [label, value] of fields) {
      const row = node("div", "adm-details__field");
      row.append(node("div", "adm-details__label", t(label)), node("div", "adm-details__value", text(value)));
      section.appendChild(row);
    }
    pane.appendChild(section);
  }

  function buildMetrics(metrics) {
    const grid = node("div", "adm-metrics");
    for (const [label, value, hint] of metrics) {
      const card = node("div", "adm-metric");
      card.append(node("div", "adm-metric__label", t(label)), node("div", "adm-metric__value", text(value)));
      if (hint) card.appendChild(node("div", "adm-metric__hint", t(hint)));
      grid.appendChild(card);
    }
    return grid;
  }

  function statusPanel(title, rows) {
    const panel = node("section", "adm-statuspanel");
    panel.appendChild(node("h2", "", t(title)));
    for (const [label, value, level] of rows) {
      const row = node("div", "adm-statusrow");
      row.appendChild(node("span", "", t(label)));
      const box = node("span", "adm-statusrow__value");
      box.append(node("span", `adm-statusdot${level === "warn" ? " adm-statusdot--warn" : level === "bad" ? " adm-statusdot--bad" : ""}`), node("span", "", t(text(value))));
      row.appendChild(box);
      panel.appendChild(row);
    }
    return panel;
  }

  function section(title) {
    const wrap = node("section", "adm-section");
    wrap.appendChild(node("h3", "adm-section__title", t(title)));
    return wrap;
  }

  function field(form, labelText, control, help) {
    const row = node("div", "adm-field");
    const label = node("label", "adm-field__label", t(labelText));
    control.id = `adm-field-${Math.random().toString(36).slice(2)}`;
    label.htmlFor = control.id;
    const box = node("div", "adm-field__control");
    box.appendChild(control);
    if (help) box.appendChild(node("div", "adm-field__help", t(help)));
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
    label.append(control, document.createTextNode(t(labelText)));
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
    const [overview, thresholds, alerts] = await Promise.all([
      api("/overview"),
      api("/status/thresholds").catch((error) => (error.notConfigured ? null : Promise.reject(error))),
      // Domain admins cannot read the alerting state; the dashboard works without it.
      api("/alerts").catch(() => null),
    ]);
    if (alerts?.delivery && (!alerts.delivery.reaching || alerts.delivery.failing)) main.appendChild(alertsUnreachableBanner(alerts.delivery));
    if (alerts?.health?.status === "degraded") main.appendChild(degradedBanner(alerts.health.reasons || []));
    if (overview.maintenance?.enabled) main.appendChild(maintenanceBanner(overview.maintenance.message));
    if (overview.dnsbl?.listed) {
      const banner = node("div", "adm-banner");
      banner.setAttribute("role", "alert");
      const where = overview.dnsbl.listings.map((item) => `${item.ip} (${item.zone})`).join(", ");
      banner.append(icon("Warning"), node("span", "", t("A server IP is on a blocklist: {where}. Receivers may reject mail from this server.", { where })));
      const open = node("a", "", t("Details"));
      open.href = "#/servers/dns";
      banner.appendChild(open);
      main.appendChild(banner);
    }
    main.appendChild(overviewTiles(overview));
    if (!domainSession()) main.appendChild(doctorPanel());
    if (thresholds) main.appendChild(thresholdPanel(thresholds));
    main.appendChild(topPanel());
    main.appendChild(livePanel());
  }

  // "Doctor": every server check in one OK/WARN/FAIL list, and the mail flow
  // test (outbound and inbound) for one domain.
  function doctorPanel() {
    const box = section("doctor");
    const results = node("div");
    const flow = node("div");
    const run = async () => {
      results.replaceChildren(node("div", "adm-listempty", t("Checking...")));
      try {
        const report = await api("/doctor");
        const rows = report.checks.map((check) => ({
          check: check.check,
          state: { ok: "ok", warn: "warning", fail: "failed" }[check.status] || check.status,
          detail: check.detail,
          fix: t(check.hint || ""),
        }));
        results.replaceChildren(
          buildTable(
            [
              { key: "check", label: "Check", width: "22%" },
              { key: "state", label: "State", width: "10%", status: true },
              { key: "detail", label: "Finding" },
              { key: "fix", label: "How to fix" },
            ],
            rows
          )
        );
      } catch (error) {
        results.replaceChildren();
        handleError(error);
      }
    };
    const actions = [{ label: "Run doctor", icon: "Health", run }];
    if (session.role !== "viewer") {
      actions.push({
        label: "Test mail flow",
        icon: "Mail",
        run: async () => {
          try {
            const domains = ((await api("/domains")).domains || []).filter((d) => !d.disabled).map((d) => d.name);
            if (!domains.length) return toast("Add an accepted domain first.", "warning");
            setupTestDialog(domains[0], flow, { domains, inbound: true });
          } catch (error) {
            handleError(error);
          }
        },
      });
    }
    box.append(toolbar(actions), node("p", "adm-hint", t("Checks configuration, database, certificate, DNS, blocklists, disks, backups, queue, sidecars and alerting.")), results, flow);
    return box;
  }

  function alertsUnreachableBanner(delivery) {
    const banner = node("div", "adm-banner adm-banner--bad");
    banner.setAttribute("role", "alert");
    // A queue failure is the more urgent cause: name it first.
    const why = [
      delivery.failing ? t("Recent alert mails could not be queued.") : "",
      delivery.reaching ? "" : t("Alerting is off or has no recipients, and no admin account has a notice address. Certificate notices and critical alerts go to {to} only.", { to: (delivery.recipients || []).join(", ") }),
    ]
      .filter(Boolean)
      .join(" ");
    banner.append(icon("Warning"), node("strong", "", t("Alerts are not reaching anyone")), node("span", "", why));
    const fix = node("a", "", t("Set a notice address"));
    fix.href = "#/permissions/adminroles";
    banner.appendChild(fix);
    return banner;
  }

  const DEGRADED_REASONS = {
    certificate_expired: "The TLS certificate has expired; clients warn or refuse to connect. Renew it.",
    certificate_expiring: "The TLS certificate expires within 7 days.",
    rspamd_down: "rspamd does not answer: mail is not spam-checked.",
    clamav_down: "ClamAV does not answer: mail is not virus-scanned.",
    backup_overdue: "The last good file backup is overdue.",
  };

  function degradedBanner(reasons) {
    const banner = node("div", "adm-banner");
    banner.setAttribute("role", "status");
    banner.append(icon("Warning"), node("strong", "", t("Degraded")), node("span", "", reasons.map((reason) => t(DEGRADED_REASONS[reason] || reason)).join(" ")));
    const open = node("a", "", t("Details"));
    open.href = "#/reporting/status";
    banner.appendChild(open);
    return banner;
  }

  function maintenanceBanner(message) {
    const banner = node("div", "adm-banner");
    banner.setAttribute("role", "status");
    banner.append(icon("Warning"), node("span", "", t("Maintenance mode is on: inbound SMTP answers 421 (try again later).")));
    if (message) banner.appendChild(node("strong", "", message));
    const manage = node("a", "", t("Manage"));
    manage.href = "#/servers/maintenance";
    banner.appendChild(manage);
    return banner;
  }

  // One tile per overview part; a part the server could not read says so.
  function overviewTiles(data) {
    const failed = (part) => !part || part.error;
    const tiles = [];
    const add = (route, label, part, show) => {
      const [value, hint, level] = failed(part) ? [t("unavailable"), "", "warn"] : part.configured === false ? [t("not configured"), ""] : show(part);
      tiles.push([route, label, value, hint, level]);
    };
    add("mailflow/queue", "Queue", data.queue, (queue) => [
      t("{count} messages", { count: queue.active }),
      t("oldest {age}, {deferred} deferred", { age: queue.oldest_age_seconds ? fmtDuration(queue.oldest_age_seconds) : "-", deferred: queue.deferred }),
      queue.failed ? "warn" : "",
    ]);
    add("protection/quarantine", "Quarantine", data.quarantine, (held) => [t("{count} messages", { count: held.messages }), ""]);
    add("servers/certificates", "Certificate", data.certificate, (cert) => {
      const date = new Date(cert.not_after).toLocaleDateString();
      const days = Math.floor(cert.expires_in_seconds / 86400);
      return [t("{count} days", { count: days }), t(days < 0 ? "expired {date}" : "expires {date}", { date }), { critical: "bad", warning: "warn" }[cert.status] || ""];
    });
    tiles.push(["servers/dns", "DNS health", t("Open the check"), t("Check MX, SPF, DKIM and DMARC"), ""]);
    add("servers/dns", "Blocklists", data.dnsbl, (lists) => {
      if (lists.pending) return [t("not checked yet"), ""];
      if (lists.no_ip) return [t("no public IP known"), t("Enter it on the DNS health page"), "warn"];
      if (lists.listed) return [t("{count} listed", { count: lists.listed }), lists.listings.map((item) => `${item.ip} ${item.zone}`).join(", "), "bad"];
      if (!lists.clean) return [t("check not possible"), t("No blocklist could be checked; see the DNS health page."), "warn"];
      return [t("not listed"), lists.refused ? t("{count} checks not possible via this resolver", { count: lists.refused }) : t("checked {time}", { time: fmtTime(lists.checked_at) }), lists.refused ? "warn" : ""];
    });
    add("servers/databases", "Free disk space", data.disk, (disk) => [
      fmtBytes(disk.free_bytes),
      t("{used}% used of {total}", { used: Math.round(disk.used_percent), total: fmtBytes(disk.total_bytes) }),
      disk.used_percent >= 95 ? "bad" : disk.used_percent >= 85 ? "warn" : "",
    ]);
    add("protection/malware", "Antispam", data.antispam, (scanners) => {
      const configured = Object.entries(scanners).filter(([, scanner]) => scanner.configured);
      const down = configured.filter(([, scanner]) => scanner.reachable === false).map(([name]) => name);
      if (!configured.length) return [t("not configured"), ""];
      // The classifier sidecar has no probe: "configured", not "ok", when nothing was checked.
      const probed = configured.some(([, scanner]) => "reachable" in scanner);
      return [down.length ? t("{names} not reachable", { names: down.join(", ") }) : t(probed ? "ok" : "configured"), configured.map(([name]) => name).join(", "), down.length ? "bad" : ""];
    });
    add("reporting/traffic", "Mail today", data.traffic, (traffic) => {
      const value = (key) => Number((traffic.values || {})[key] || 0);
      return [
        t("{count} received", { count: value("smtp_messages") }),
        t("{delivered} delivered, {spam} spam, {rejected} rejected", { delivered: value("delivered"), spam: value("smtp_spam"), rejected: value("smtp_rejected") }),
      ];
    });
    add("reporting/logins", "Sign-ins (24 h)", data.sign_ins, (logins) => [t("{count} successful", { count: logins.success }), t("{count} failed", { count: logins.failure })]);
    add("servers/connections", "Open connections", data.connections, (connections) => [String(connections.open), t("IMAP, SMTP and others")]);
    add("servers/maintenance", "Maintenance", data.maintenance, (maintenance) => [t(maintenance.enabled ? "on" : "off"), maintenance.message || "", maintenance.enabled ? "warn" : ""]);
    const grid = node("div", "adm-metrics");
    for (const [route, label, value, hint, level] of tiles) {
      const tile = node("a", `adm-metric adm-tile${level ? ` adm-tile--${level}` : ""}`);
      tile.href = `#/${route}`;
      tile.append(node("div", "adm-metric__label", t(label)), node("div", "adm-metric__value", value));
      if (hint) tile.appendChild(node("div", "adm-metric__hint", hint));
      grid.appendChild(tile);
    }
    return grid;
  }

  async function loadMaintenance(main) {
    const [current, reloads] = await Promise.all([api("/maintenance"), api("/reload")]);
    const form = node("form", "adm-form");
    form.addEventListener("submit", (event) => event.preventDefault());
    form.appendChild(
      node(
        "div",
        "adm-form__intro",
        t("While maintenance mode is on, the MX and submission ports answer every new connection with 421 4.3.2 and the message below, so senders retry later and nothing is lost. IMAP, the webmail and the admin center keep working; the webmail shows the message as a banner.")
      )
    );
    const part = node("div", "adm-form__section");
    part.appendChild(node("h3", "", t("maintenance mode")));
    const enabled = checkbox(part, "Maintenance mode on", current.enabled);
    const message = field(part, "Message", input("text", current.message || ""), "One line, at most 200 characters. SMTP clients see it only when it is plain ASCII; otherwise a standard text.");
    message.maxLength = 200;
    form.appendChild(part);
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Save", "mt-btn mt-btn--primary", async () => {
        try {
          const saved = await api("/maintenance", "PUT", { enabled: enabled.checked, message: message.value.trim() });
          toast(saved.enabled ? "Maintenance mode is on." : "Maintenance mode is off.", saved.enabled ? "warning" : "info");
        } catch (error) {
          handleError(error);
        }
      })
    );
    if (canWrite()) form.appendChild(actions);
    main.appendChild(form);

    const box = section("component reloads");
    box.appendChild(
      node(
        "p",
        "adm-hint",
        t("Reload rmail's own components without a restart. Each reload is safe to repeat. The DNS resolver and the rspamd, ClamAV and classifier sidecar clients keep no state between calls, so there is nothing to reset; other containers are restarted outside rmail.")
      )
    );
    for (const component of reloads.components || []) {
      const row = node("div", "adm-statusrow");
      row.appendChild(node("span", "", t(component.label)));
      const result = node("span", "adm-hint");
      const run = button("Reload", "mt-btn", async () => {
        run.disabled = true;
        try {
          const done = await api(`/reload/${encodeURIComponent(component.id)}`, "POST");
          result.textContent = t(done.message);
        } catch (error) {
          result.textContent = error.message;
          handleError(error);
        } finally {
          run.disabled = false;
        }
      });
      const value = node("span", "adm-statusrow__value");
      value.append(result, run);
      row.appendChild(value);
      box.appendChild(row);
    }
    main.appendChild(box);
  }

  // Top senders, recipients and client addresses from the message trace.
  function topPanel() {
    const box = section("top senders, recipients and clients");
    const bar = node("div", "adm-toolbar");
    const host = node("div", "adm-toplists");
    const show = async (hours, control) => {
      for (const other of bar.querySelectorAll("button")) other.classList.toggle("is-primary", other === control);
      let data;
      try {
        data = await api(`/trace/top?hours=${hours}`);
      } catch (error) {
        if (error.status === 401) return handleError(error);
        host.replaceChildren(node("div", "adm-listempty", error.notConfigured ? "Message trace is not available." : error.message));
        return;
      }
      host.textContent = "";
      for (const [key, label] of [["senders", "Sender"], ["recipients", "Recipient"], ["clients", "Client IP"], ["sender_domains", "Sender domain"], ["recipient_domains", "Recipient domain"]]) {
        const rows = data[key] || [];
        const column = node("div", "adm-toplist");
        column.appendChild(buildTable([{ key: "address", label }, { key: "messages", label: "Messages", width: "28%" }], rows));
        if (!rows.length) column.appendChild(node("div", "adm-listempty", t("No messages recorded.")));
        host.appendChild(column);
      }
    };
    for (const [hours, label] of [[24, "Last 24 hours"], [168, "Last 7 days"]]) {
      const control = button("", "adm-toolbar__action", () => show(hours, control));
      control.append(icon("Clock"), node("span", "", t(label)));
      bar.appendChild(control);
    }
    box.append(bar, host);
    show(24, bar.querySelector("button"));
    return box;
  }

  // Live trace events over Server-Sent Events. fetch() (not EventSource) so
  // the bearer token stays in a header; stopped on navigation and sign-out.
  const liveView = { controller: null };

  function stopLive() {
    liveView.controller?.abort();
    liveView.controller = null;
  }

  function livePanel() {
    stopLive();
    const box = section("live events");
    const bar = node("div", "adm-toolbar");
    const status = node("span", "adm-hint", t("Stopped."));
    const rows = [];
    const host = node("div");
    const draw = () => {
      host.replaceChildren(
        rows.length
          ? buildTable(
              [
                { key: "time", label: "Time", width: "12%" },
                { key: "event", label: "Event", width: "12%", status: true },
                { key: "sender", label: "Sender", width: "24%" },
                { key: "recipients", label: "Recipients" },
                { key: "client", label: "Client IP", width: "14%" },
              ],
              rows
            )
          : node("div", "adm-listempty", t("No events yet."))
      );
    };
    const start = async () => {
      stopLive();
      const controller = new AbortController();
      liveView.controller = controller;
      status.textContent = t("Listening...");
      try {
        const response = await fetch(`${API}/trace/live`, {
          headers: { Accept: "text/event-stream", Authorization: `Bearer ${session.token}` },
          credentials: "same-origin",
          cache: "no-store",
          signal: controller.signal,
        });
        if (response.status === 401) return showLogin("Your session has ended. Sign in again.");
        if (!response.ok || !response.body) {
          status.textContent = response.status === 429 ? "Too many live views are open." : "Live events are not available.";
          return;
        }
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          let cut;
          while ((cut = buffer.indexOf("\n\n")) >= 0) {
            const chunk = buffer.slice(0, cut);
            buffer = buffer.slice(cut + 2);
            if (!chunk.startsWith("data: ")) continue;
            let item;
            try {
              item = JSON.parse(chunk.slice(6));
            } catch {
              continue;
            }
            rows.unshift({
              time: new Date(Number(item.at) * 1000).toLocaleTimeString(),
              event: item.event,
              sender: item.sender,
              recipients: (item.recipients || []).join(", "),
              client: item.client_ip,
            });
            rows.length = Math.min(rows.length, 50);
            draw();
          }
        }
        if (liveView.controller === controller) status.textContent = t("The stream ended. Start again to continue.");
      } catch {
        if (liveView.controller === controller) status.textContent = t("The connection was lost.");
      } finally {
        if (liveView.controller === controller) liveView.controller = null;
      }
    };
    const startButton = button("", "adm-toolbar__action", start);
    startButton.append(icon("LightningBolt"), node("span", "", t("Start")));
    const stopButton = button("", "adm-toolbar__action", () => {
      stopLive();
      status.textContent = t("Stopped.");
    });
    stopButton.append(icon("Cancel"), node("span", "", t("Stop")));
    bar.append(startButton, stopButton, status);
    box.append(bar, host);
    draw();
    return box;
  }

  function thresholdDialog(current) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const limits = [
      ["max_active", "Active queue jobs", "Messages waiting in the queue."],
      ["max_oldest_age_seconds", "Oldest job age (seconds)", "86400 is one day."],
      ["max_failed", "Failed jobs", "Messages that bounced for good."],
      ["max_deferred", "Deferred jobs", "Messages waiting for a retry."],
      ["max_skipped", "Skipped jobs", "Unreadable queue entries; 0 alerts on the first one."],
      ["max_rejected_today", "Rejected today", "SMTP rejections since midnight."],
    ];
    const inputs = {};
    for (const [key, label, hint] of limits) {
      inputs[key] = field(wrapper, label, input("number", String(current[key] ?? "")), hint);
      inputs[key].min = "0";
    }
    showDialog({
      title: "Monitoring thresholds",
      body: wrapper,
      confirmLabel: "Save",
      onConfirm: async () => {
        const body = {};
        for (const [key] of limits) {
          const value = Number(inputs[key].value);
          if (!Number.isInteger(value) || value < 0) {
            toast("Enter whole numbers of 0 or more.", "warning");
            return false;
          }
          body[key] = value;
        }
        try {
          await api("/status/thresholds", "PUT", body);
          toast("Thresholds saved.");
          render();
          return true;
        } catch (error) {
          handleError(error);
          return false;
        }
      },
    });
  }

  function thresholdPanel(report) {
    const rows = [["Overall", report.healthy ? "healthy" : "attention required", report.healthy ? "ok" : "bad"]];
    if (report.incomplete) rows.push(["Data", "incomplete snapshot", "warn"]);
    for (const breach of report.breaches || []) {
      rows.push([breach.metric, `${breach.observed} (limit ${breach.limit})`, "bad"]);
    }
    return statusPanel("monitoring thresholds", rows);
  }

  // List filters of the queue and quarantine pages, kept across renders.
  const queueFilter = { sender: "", recipient: "", domain: "", state: "", min_age: "" };
  const quarantineFilter = { sender: "", recipient: "", reason: "", min_score: "", since: "", until: "" };
  // Ids per bulk request (the server's cap).
  const BULK = 100;

  // Filter form: fields are [key, label, control]; submit copies the values
  // into `filter` and reloads the page.
  function filterBar(filter, fields) {
    const form = node("form", "adm-form adm-tracebar");
    for (const [key, label, control] of fields) {
      control.value = filter[key];
      field(form, label, control);
    }
    const apply = node("button", "mt-btn mt-btn--primary", t("Filter"));
    apply.type = "submit";
    form.appendChild(apply);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      for (const [key, , control] of fields) filter[key] = control.value.trim();
      render();
    });
    return form;
  }

  function choice(options) {
    const control = document.createElement("select");
    control.className = "mt-select";
    for (const [value, label] of options) {
      const option = node("option", "", t(label));
      option.value = value;
      control.appendChild(option);
    }
    return control;
  }

  function queryString(params) {
    const search = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) if (value) search.set(key, value);
    const encoded = search.toString();
    return encoded ? `?${encoded}` : "";
  }

  // POST `action` for `ids` to a bulk endpoint in server-sized chunks; toasts
  // the outcome and reloads. Returns false on an error (keeps a dialog open).
  async function bulkAction(path, action, ids) {
    let done = 0;
    let failed = 0;
    let allowed = 0;
    try {
      for (let at = 0; at < ids.length; at += BULK) {
        const result = await api(path, "POST", { action, ids: ids.slice(at, at + BULK) });
        done += result.done;
        failed += result.failed.length;
        allowed += (result.allowed || []).length;
      }
    } catch (error) {
      handleError(error);
      if (!done) return false;
    }
    state.selectedId = null;
    toast(t("{done} of {total} messages done.", { done, total: ids.length }), failed ? "warning" : "info");
    if (action === "release_allow") toast(t("{count} senders added to the allow list.", { count: allowed }));
    render();
    return true;
  }

  // Equal causes group together: IPs and long ids/counters are masked.
  function deferralReason(status) {
    return String(status || t("no reply recorded"))
      .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, "#")
      .replace(/\b(?=[0-9A-Za-z]*\d)[0-9A-Za-z]{6,}\b/g, "#")
      .slice(0, 120);
  }

  // Deferred recipients grouped by domain and reason, with group actions.
  function deferralPanel(rows, act) {
    const groups = new Map();
    for (const row of rows) {
      if (row.state !== "deferred") continue;
      for (const recipient of row.job.recipients || []) {
        if (recipient.outcome !== "deferred") continue;
        const domain = recipient.address.split("@").pop().toLowerCase();
        const reason = deferralReason(recipient.status);
        const key = `${domain}\n${reason}`;
        if (!groups.has(key)) groups.set(key, { domain, reason, ids: new Set() });
        groups.get(key).ids.add(row.id);
      }
    }
    if (!groups.size) return null;
    const panel = section("deferrals by domain and reason");
    const table = node("table", "adm-grid");
    const headRow = document.createElement("tr");
    for (const label of ["Domain", "Reason", "Messages", ""]) headRow.appendChild(node("th", "", label && t(label)));
    table.appendChild(document.createElement("thead")).appendChild(headRow);
    const body = table.appendChild(document.createElement("tbody"));
    const sorted = [...groups.values()].sort((a, b) => b.ids.size - a.ids.size);
    for (const group of sorted) {
      const tr = body.appendChild(document.createElement("tr"));
      for (const value of [group.domain, group.reason, String(group.ids.size)]) {
        const td = node("td", "", value);
        td.title = value;
        tr.appendChild(td);
      }
      const actions = node("td");
      for (const [name, label, action] of [["Send", "Retry this group", "retry"], ["Delete", "Delete this group", "delete"]]) {
        const control = button("", "mt-icon-btn", () => act(action, [...group.ids], true));
        control.title = t(label);
        control.setAttribute("aria-label", t(label));
        control.appendChild(icon(name));
        actions.appendChild(control);
      }
      tr.appendChild(actions);
    }
    panel.appendChild(table);
    return panel;
  }

  async function loadQueue(main) {
    main.appendChild(
      filterBar(queueFilter, [
        ["sender", "Sender", input("text")],
        ["recipient", "Recipient", input("text")],
        ["domain", "Recipient domain", input("text")],
        ["state", "State", choice([["", "Any state"], ["pending", "pending"], ["deferred", "deferred"], ["failed", "failed"], ["delivered", "delivered"]])],
        ["min_age", "Older than", choice([["", "Any age"], ["3600", "1 hour"], ["21600", "6 hours"], ["86400", "1 day"], ["259200", "3 days"]])],
      ])
    );
    const data = await api(`/queue${queryString(queueFilter)}`);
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
    const picked = new Set();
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
    // Retry or delete `ids`; a group delete also drops the job's other recipients.
    const bulk = (action, ids, group) => {
      if (!ids.length) return toast("Select messages first.", "warning");
      if (action === "retry") return bulkAction("/queue/bulk", action, ids);
      const message = group
        ? "{count} messages are removed from the queue, including their recipients in other groups."
        : "{count} messages are removed from the queue and will not be delivered.";
      showConfirm("Delete queued messages?", t(message, { count: ids.length }), "Delete", () => bulkAction("/queue/bulk", action, ids));
    };
    const visiblePicked = () => rows.filter(matchesSearch).filter((row) => picked.has(row.id)).map((row) => row.id);
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          ...(canWrite()
            ? [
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
                { label: "Retry selected", icon: "Send", run: () => bulk("retry", visiblePicked()) },
                { label: "Delete selected", icon: "Delete", run: () => bulk("delete", visiblePicked()) },
              ]
            : []),
        ],
        true,
        () => view.update()
      )
    );
    const groups = deferralPanel(rows, bulk);
    if (groups) main.appendChild(groups);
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
      (row, pane) => queueDetail(row, pane),
      picked
    );
    if (data.truncated || data.skipped) {
      view.status.appendChild(node("span", "", `${data.truncated ? "List truncated. " : ""}${data.skipped ? `${data.skipped} unreadable entries skipped.` : ""}`));
    }
    main.appendChild(view.element);
  }

  // Delivery attempts of a job from the message trace (matched by Message-ID
  // and sender since the job was queued), oldest first.
  async function deliveryAttempts(job) {
    if (!job.message_id) return [["", t("The message has no Message-ID, so its attempts cannot be looked up.")]];
    const params = { message_id: job.message_id, sender: job.sender, days: "30", limit: "100" };
    const trace = await api(`/trace${queryString(params)}`);
    const attempts = (trace.events || [])
      .filter((event) => event.direction === "delivery" && Date.parse(event.at) / 1000 >= job.created_at - 60)
      .reverse()
      .map((event) => [fmtTime(Date.parse(event.at) / 1000), `${event.event}: ${event.detail || "-"} (${event.recipients.join(", ")})`]);
    return attempts.length ? attempts : [["", t("No delivery attempts recorded yet.")]];
  }

  async function queueDetail(row, pane) {
    let job = row.job;
    try {
      job = await api(`/queue/${encodeURIComponent(row.id)}`);
    } catch (error) {
      if (error.status === 401) return handleError(error);
    }
    let attempts;
    try {
      attempts = await deliveryAttempts(job);
    } catch (error) {
      if (error.status === 401) return handleError(error);
      attempts = [["", t("The message trace is not available.")]];
    }
    if (String(state.selectedId) !== String(row.id)) return;
    pane.textContent = "";
    detailHead(pane, job.sender || "<>", job.id, job.state);
    detailSection(pane, "message", [
      ["State", t(job.state)],
      ["Attempts", job.attempts],
      ["Size", fmtBytes(job.payload_bytes)],
      ["Created", fmtTime(job.created_at)],
      ["Next attempt", fmtTime(job.next_attempt_at)],
      ["Expires", fmtTime(job.expires_at)],
    ]);
    detailSection(
      pane,
      "recipients",
      (job.recipients || []).map((recipient) => [recipient.address, recipient.status ? `${t(recipient.outcome)}: ${recipient.status}` : t(recipient.outcome)])
    );
    detailSection(pane, "delivery attempts", attempts.concat([["Next retry", job.state === "pending" || job.state === "deferred" ? fmtTime(job.next_attempt_at) : "-"]]));
  }

  async function loadQuarantine(main) {
    main.appendChild(
      filterBar(quarantineFilter, [
        ["sender", "Sender", input("text")],
        ["recipient", "Recipient", input("email")],
        ["reason", "Reason", choice([["", "Any reason"], ["phishing", "phishing"], ["score", "spam score"], ["policy", "mail rule (admin policy)"], ["other", "other"]])],
        ["min_score", "Score from", input("number")],
        ["since", "Held from", input("date")],
        ["until", "Held until", input("date")],
      ])
    );
    // The date fields are local days; the API takes Unix seconds.
    // Advance by calendar day, not 86400 s, so DST days end at the next local midnight.
    const day = (value, plus) => {
      if (!value) return "";
      const date = new Date(`${value}T00:00`);
      date.setDate(date.getDate() + plus);
      return String(date.getTime() / 1000);
    };
    const params = { ...quarantineFilter, since: day(quarantineFilter.since, 0), until: day(quarantineFilter.until, 1) };
    const data = await api(`/quarantine${queryString(params)}`);
    const rows = (data.messages || []).map((held) => ({
      id: held.id,
      from: held.sender,
      to: held.recipients.join(", "),
      subject: held.subject || "(no subject)",
      score: held.score == null ? "-" : held.score.toFixed(1),
      reason: t(held.reason),
      held: fmtTime(held.held_at),
      expires: fmtTime(held.expires_at),
      held_message: held,
    }));
    const picked = new Set();
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    // Checked visible rows, or else the open one.
    const targets = () => {
      const visible = rows.filter(matchesSearch).filter((row) => picked.has(row.id)).map((row) => row.id);
      return visible.length ? visible : selected() ? [selected().id] : [];
    };
    const act = (action, title, message, label, danger) => () => {
      const ids = targets();
      if (!ids.length) return toast("Select a message first.", "warning");
      showConfirm(title, t(message, { count: ids.length }), label, () => bulkAction("/quarantine/bulk", action, ids), danger);
    };
    const actions = [
      { label: "Refresh", icon: "Refresh", run: render },
      ...(canWrite()
        ? [
            { label: "Release", icon: "MailForward", run: act("release", "Release messages?", "{count} messages are delivered to their recipients.", "Release", false) },
            { label: "Delete", icon: "Delete", run: act("delete", "Delete held messages?", "{count} messages are deleted permanently.", "Delete", true) },
          ]
        : []),
    ];
    // Allow entries are admin-wide, so domain admins do not get this action.
    if (canWrite() && !domainSession()) {
      actions.push({
        label: "Release and allow sender",
        icon: "CheckMark",
        run: act(
          "release_allow",
          "Release and allow senders?",
          "{count} messages are delivered and their senders are added to the admin-wide allow list (their spam score is lowered from now on).",
          "Release and allow",
          false
        ),
      });
    }
    main.appendChild(toolbar(actions, true, () => view.update()));
    const view = listView(
      [
        { key: "from", label: "From", width: "20%" },
        { key: "to", label: "To", width: "20%" },
        { key: "subject", label: "Subject", width: "26%" },
        { key: "score", label: "Score", width: "7%" },
        { key: "reason", label: "Reason", width: "9%" },
        { key: "held", label: "Held" },
      ],
      rows,
      (row, pane) => quarantineDetail(row, pane),
      picked
    );
    main.appendChild(view.element);
  }

  async function quarantineDetail(row, pane) {
    let held = null;
    try {
      held = await api(`/quarantine/${encodeURIComponent(row.id)}`);
    } catch (error) {
      if (error.status === 401) return handleError(error);
    }
    if (String(state.selectedId) !== String(row.id)) return;
    pane.textContent = "";
    detailHead(pane, row.subject, row.from, t("score {score}", { score: row.score }));
    detailSection(pane, "held message", [
      ["From", row.from],
      ["To", row.to],
      ["Spam score", row.score],
      ["Held", row.held],
      ["Expires", row.expires],
      ["ID", row.id],
    ]);
    if (!held) return;
    const why = held.why || {};
    const recorded = (value) => value || t("not recorded");
    detailSection(pane, "why held", [
      ["Reason", t(held.reason)],
      ["Spam score", recorded(why.spam_score)],
      ["Classifier", recorded(why.antispam && `${why.antispam}${why.antispam_mode ? ` (${why.antispam_mode})` : ""}`)],
      ["Classifier scores", recorded(why.antispam_scores)],
      ["SPF", recorded(why.spf)],
      ["DKIM", recorded(why.dkim)],
      ["DMARC", recorded(why.dmarc)],
      ["Rspamd symbols", t("not recorded")],
      ["Virus scan", t("Infected mail is rejected, never held.")],
    ]);
    const preview = held.preview || {};
    detailSection(pane, "headers", preview.headers || []);
    const attachments = (preview.attachments || []).map((file) => [file.name, `${file.type}, ${fmtBytes(file.size)}`]);
    detailSection(pane, "attachments", attachments.length ? attachments : [["", t("none")]]);
    // Plain text only: nothing in the message is rendered, run or fetched.
    const box = node("section", "adm-details__section");
    box.appendChild(node("h4", "", t("preview (text only)")));
    box.appendChild(node("pre", "adm-log",preview.text || t("No text part.")));
    if (preview.truncated) box.appendChild(node("p", "adm-field__help", t("The preview is shortened; the message is longer.")));
    pane.appendChild(box);
  }

  async function loadRules(main) {
    const data = await api("/rules");
    const describe = (items) =>
      items.map((item) => Object.entries(item).map(([key, value]) => (key === "type" ? value : `${key}=${Array.isArray(value) ? value.join(",") : value}`)).join(" ")).join("; ");
    const rows = (data.rules || []).map((rule) => ({
      id: rule.id,
      name: rule.name,
      priority: rule.priority,
      direction: t(rule.applies_to),
      state: rule.enabled ? "enabled" : "disabled",
      hits: (data.hits || {})[rule.id] || 0,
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
          ...(canWrite()
            ? [
                { label: "New", icon: "Add", run: () => ruleDialog() },
                { label: "From template", icon: "Copy", run: () => templateDialog(data.templates || []) },
                { label: "Edit", icon: "Edit", run: () => (selected() ? ruleDialog(selected().rule) : toast("Select a rule first.", "warning")) },
                { label: "Delete", icon: "Delete", run: remove },
              ]
            : []),
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "priority", label: "Priority", width: "10%" },
        { key: "name", label: "Name", width: "40%" },
        { key: "direction", label: "Applies to", width: "18%" },
        { key: "hits", label: "Hits", width: "10%" },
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
          ["Stop after match", t(row.rule.stop ? "Yes" : "No")],
          ["Hits since start or last change", row.hits],
        ]);
      }
    );
    main.appendChild(view.element);
    main.appendChild(ruleOrderPanel(data.rules || []));
    main.appendChild(ruleTesterPanel());
  }

  // Drag (or move with the arrow buttons), then save: priorities become
  // 10, 20, 30 ... and only the rules whose priority changed are saved.
  function ruleOrderPanel(rules) {
    const panel = section("order");
    panel.appendChild(node("div", "adm-form__notice", t("Rules run from top to bottom. Drag a rule or use the arrow buttons, then save the order.")));
    const order = rules.slice();
    const list = node("ol", "adm-order");
    let dragged = null;
    const arrow = (iconName, label, run) => {
      const control = button("", "mt-icon-btn", run);
      control.title = t(label);
      control.setAttribute("aria-label", t(label));
      control.appendChild(icon(iconName));
      return control;
    };
    const move = (from, to, focusLabel) => {
      if (to < 0 || to >= order.length || from === to) return;
      order.splice(to, 0, order.splice(from, 1)[0]);
      draw();
      if (focusLabel) list.children[to]?.querySelector(`[aria-label="${t(focusLabel)}"]:not(:disabled)`)?.focus();
    };
    function draw() {
      list.textContent = "";
      order.forEach((rule, index) => {
        const item = node("li", "adm-order__item");
        item.draggable = true;
        item.addEventListener("dragstart", (event) => {
          dragged = index;
          event.dataTransfer.effectAllowed = "move";
          event.dataTransfer.setData("text/plain", String(index));
        });
        item.addEventListener("dragover", (event) => event.preventDefault());
        item.addEventListener("dragend", () => {
          dragged = null;
        });
        item.addEventListener("drop", (event) => {
          event.preventDefault();
          if (dragged !== null) move(dragged, index);
          dragged = null;
        });
        const up = arrow("ChevronUp", "Move up", () => move(index, index - 1, "Move up"));
        const down = arrow("ChevronDown", "Move down", () => move(index, index + 1, "Move down"));
        up.disabled = index === 0;
        down.disabled = index === order.length - 1;
        item.append(
          node("span", "adm-order__name", rule.name),
          node("span", "adm-order__meta", t(rule.enabled ? rule.applies_to : "disabled")),
          up,
          down
        );
        list.appendChild(item);
      });
    }
    draw();
    panel.appendChild(list);
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Save order", "mt-btn mt-btn--primary", async () => {
        // Priorities only, all or none: other edits to a rule stay untouched.
        const changed = order
          .map((rule, index) => ({ id: rule.id, priority: (index + 1) * 10 }))
          .filter((placed) => placed.priority !== rules.find((r) => r.id === placed.id).priority);
        if (!changed.length) return toast("Rule order saved.");
        try {
          await api("/rules/order", "POST", changed);
          toast("Rule order saved.");
          render();
        } catch (error) {
          handleError(error);
        }
      })
    );
    if (canWrite()) panel.appendChild(actions);
    return panel;
  }

  // Runs a sample message through the saved rules; nothing is delivered.
  function ruleTesterPanel() {
    const panel = section("test a message");
    const form = node("div", "adm-form");
    form.appendChild(node("div", "adm-form__notice", t("Checks a sample message against the saved rules and shows which match and what would happen. Nothing is delivered and hit counters do not change.")));
    const direction = document.createElement("select");
    direction.className = "mt-select";
    for (const [value, label] of [["inbound", "Inbound (MX)"], ["outbound", "Outbound (submission)"]]) {
      const option = node("option", "", t(label));
      option.value = value;
      direction.appendChild(option);
    }
    field(form, "Direction", direction);
    const sender = field(form, "Sender", input("text", ""));
    const recipients = field(form, "Recipients", input("text", ""), "Comma-separated addresses.");
    const subject = field(form, "Subject", input("text", ""));
    const message = field(
      form,
      "Message (optional)",
      textarea("From: sender@example.com\nSubject: Hello\n\nBody"),
      "Paste a full message with headers to test header and attachment conditions. When given, it is used instead of the subject field."
    );
    const result = node("div", "adm-form__notice");
    result.hidden = true;
    result.setAttribute("aria-live", "polite");
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Test", "mt-btn mt-btn--primary", async () => {
        try {
          const report = await api("/rules/test", "POST", {
            direction: direction.value,
            sender: sender.value.trim(),
            recipients: recipients.value.split(/[\s,;]+/).filter(Boolean),
            subject: subject.value,
            message: message.value,
          });
          const outcome = [];
          if (report.reject) outcome.push(t("Rejected: {text}", { text: report.reject }));
          if (report.quarantine) outcome.push(t("Quarantined"));
          if (report.junk) outcome.push(t("Delivered to Junk"));
          if (report.headers) outcome.push(t("Adds headers: {headers}", { headers: report.headers.trim().replace(/\r\n/g, "; ") }));
          if (!report.reject && report.recipients.length) outcome.push(t("Recipients: {list}", { list: report.recipients.join(", ") }));
          result.textContent = report.matched.length
            ? `${t("Matching rules: {names}.", { names: report.matched.map((m) => m.name).join(", ") })} ${outcome.join(" · ") || t("No change.")}`
            : t("No rule matches this message.");
          result.hidden = false;
        } catch (error) {
          if (error.status === 400) toast(error.message, "error");
          else handleError(error);
        }
      })
    );
    form.append(actions, result);
    panel.appendChild(form);
    return panel;
  }

  function templateDialog(templates) {
    if (!templates.length) return toast("No templates are available.", "warning");
    const wrapper = node("div", "adm-form adm-form--dialog");
    const pick = document.createElement("select");
    pick.className = "mt-select";
    templates.forEach((template, index) => {
      const option = node("option", "", t(template.title));
      option.value = String(index);
      pick.appendChild(option);
    });
    field(wrapper, "Template", pick);
    const about = node("div", "adm-form__notice");
    const describe = () => (about.textContent = t(templates[Number(pick.value)].description));
    pick.addEventListener("change", describe);
    describe();
    wrapper.appendChild(about);
    showDialog({
      title: "New rule from template",
      body: wrapper,
      confirmLabel: "Continue",
      onConfirm: () => {
        const template = templates[Number(pick.value)];
        // No id: the editor saves it as a new rule (POST).
        window.setTimeout(() => ruleDialog({ ...template.rule, name: t(template.rule.name) }), 0);
        return true;
      },
    });
  }

  function ruleDialog(rule) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const name = field(wrapper, "Name", input("text", rule ? rule.name : ""));
    const priority = field(wrapper, "Priority", input("number", rule ? rule.priority : 100), "Lower runs first.");
    const direction = document.createElement("select");
    direction.className = "mt-select";
    for (const [value, label] of [["inbound", "Inbound (MX)"], ["outbound", "Outbound (submission)"], ["all", "Both"]]) {
      const option = node("option", "", t(label));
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
      title: rule && rule.id ? `Edit ${rule.name}` : "New rule",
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
          await api(rule && rule.id ? `/rules/${rule.id}` : "/rules", rule && rule.id ? "PUT" : "POST", body);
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
          ...(canWrite()
            ? [
                { label: "New", icon: "Add", run: listDialog },
                { label: "Remove", icon: "Delete", run: remove },
              ]
            : []),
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
      const option = node("option", "", t(label));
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
    form.appendChild(node("div", "adm-form__notice", t("Inbound mail is scored by rspamd. A message at or above a level gets that action; the highest level reached wins. rspamd's own reject and greylist decisions always apply.")));
    const part = node("div", "adm-form__section");
    part.appendChild(node("h3", "", t("actions by score")));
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
    if (canWrite()) form.appendChild(actions);
    main.appendChild(form);
    main.appendChild(await spamDomainPanel(current));
    main.appendChild(await greylistPanel());
    main.appendChild(await bayesPanel());
  }

  async function greylistPanel() {
    const panel = section("greylisting");
    let data;
    try {
      data = await api("/greylisting");
    } catch (error) {
      if (!error.notConfigured) throw error;
      return panel;
    }
    const form = node("div", "adm-form");
    form.appendChild(node("div", "adm-form__notice", t("The first message from an unknown sending network to a recipient is deferred (451); real mail servers retry and get through, most spam bots do not. Allow-listed IP addresses and private networks are never delayed.")));
    const enabled = checkbox(form, "Greylist new senders", data.enabled);
    const delay = field(form, "Delay (seconds)", input("number", String(data.delay_secs)), "30 to 3600; 300 is common.");
    form.appendChild(node("div", "adm-form__notice", t("Remembered now: {passed} passed and {pending} waiting sender/recipient pairs, {networks} known networks.", { passed: data.passed, pending: data.pending, networks: data.networks })));
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Save", "mt-btn mt-btn--primary", async () => {
        try {
          await api("/greylisting", "PUT", { enabled: enabled.checked, delay_secs: Number(delay.value) });
          toast("Greylisting saved.");
        } catch (error) {
          if (error.status === 400) toast(error.message, "error");
          else handleError(error);
        }
      })
    );
    if (canWrite()) form.appendChild(actions);
    panel.appendChild(form);
    return panel;
  }

  // Per-domain score tiers; mail to several domains uses the strictest.
  async function spamDomainPanel(base) {
    const panel = section("per-domain levels");
    const data = await api("/antispam/domains").catch(() => ({ domains: {} }));
    const domains = data.domains || {};
    const save = async (next, done) => {
      try {
        await api("/antispam/domains", "PUT", next);
        toast(done);
        render();
        return true;
      } catch (error) {
        if (error.status === 400) toast(error.message, "error");
        else handleError(error);
        return false;
      }
    };
    const rows = Object.entries(domains).map(([domain, t]) => ({
      domain,
      levels: `tag ${t.tag_score} · Junk ${t.junk_score} · quarantine ${t.quarantine_score ?? "off"} · reject ${t.reject_score}`,
    }));
    panel.appendChild(node("div", "adm-form__notice", t("A domain listed here uses its own levels instead of the ones above. A message to several domains gets the strictest level of each kind.")));
    panel.appendChild(buildTable([{ key: "domain", label: "Domain", width: "30%" }, { key: "levels", label: "Levels" }], rows));
    const edit = () => {
      const wrapper = node("div", "adm-form adm-form--dialog");
      const domain = field(wrapper, "Domain", input("text", ""), "An accepted domain; saving an existing one replaces its levels.");
      const num = (label, value) => {
        const control = input("number", value);
        control.step = "0.5";
        return field(wrapper, label, control);
      };
      const tag = num("Tag from score", base.tag_score);
      const junk = num("Junk folder from score", base.junk_score);
      const quarantine = num("Quarantine from score (empty = off)", base.quarantine_score ?? "");
      const reject = num("Reject from score", base.reject_score);
      showDialog({
        title: "Domain spam levels",
        body: wrapper,
        confirmLabel: "Save",
        onConfirm: () => {
          const next = { ...domains };
          next[domain.value.trim().toLowerCase()] = {
            tag_score: Number(tag.value),
            junk_score: Number(junk.value),
            quarantine_score: quarantine.value.trim() === "" ? null : Number(quarantine.value),
            reject_score: Number(reject.value),
          };
          return save(next, "Domain levels saved.");
        },
      });
    };
    const removeDialog = () => {
      const wrapper = node("div", "adm-form adm-form--dialog");
      const domain = field(wrapper, "Domain", input("text", ""));
      showDialog({
        title: "Remove domain levels",
        body: wrapper,
        confirmLabel: "Remove",
        onConfirm: () => {
          const next = { ...domains };
          delete next[domain.value.trim().toLowerCase()];
          return save(next, "Domain uses the default levels again.");
        },
      });
    };
    const actions = node("div", "adm-form__actions");
    actions.append(button("Add or change domain", "mt-btn", edit), button("Remove domain", "mt-btn", removeDialog));
    if (canWrite()) panel.appendChild(actions);
    return panel;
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
          ...(canWrite()
            ? [
                { label: "New key", icon: "Add", run: () => dkimDialog(selected()) },
                { label: "Activate", icon: "CheckMark", run: activate },
                { label: "Delete", icon: "Delete", run: remove },
              ]
            : []),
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
          button(row.key.pending ? "Copy pending record value" : "Copy record value", "mt-btn", () =>
            copyValue((row.key.pending || row.key).dns_value)
          )
        );
        pane.appendChild(actions);
      }
    );
    main.appendChild(view.element);
  }

  async function loadDomains(main) {
    const data = await api("/domains");
    const rows = (data.domains || []).map((domain) => ({ id: domain.name, name: domain.name, state: domain.disabled ? "disabled" : "active", mailboxes: domain.mailboxes, health: "-", catchAll: domain.catch_all || "-", domain }));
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
    const domainActions = [
      { label: "Refresh", icon: "Refresh", run: render },
      ...(canWrite() && !domainSession() ? [{ label: "New", icon: "Add", run: () => domainDialog() }] : []),
      ...(canWrite() ? [{ label: "Edit", icon: "Edit", run: () => (selected() ? domainDialog(selected()) : toast("Select a domain first.", "warning")) }] : []),
      ...(canWrite() && !domainSession() ? [{ label: "Remove", icon: "Delete", run: remove }] : []),
    ];
    main.appendChild(toolbar(domainActions, true, () => view.update()));
    const view = listView(
      [
        { key: "name", label: "Domain", width: "36%" },
        { key: "state", label: "State", width: "16%", status: true },
        { key: "mailboxes", label: "Mailboxes", width: "14%" },
        { key: "health", label: "DNS health", width: "14%" },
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
        if (row.checks) {
          const failed = row.checks.filter((check) => check.status === "warning" || check.status === "error");
          const passed = row.checks.length > 0 && row.checks.every((check) => check.status === "ok");
          detailSection(
            pane,
            "DNS health",
            failed.length ? failed.map((check) => [check.name, `${check.detail} ${t(DNS_FIXES[check.name] || "")}`]) : [["Checks", t(passed ? "All checks passed." : "No failed checks; some could not run.")]]
          );
        }
      }
    );
    main.appendChild(view.element);
    fillDomainHealth(rows, view);
  }

  // DNS health grades for the domain list, a few lookups at a time after the
  // list is shown (each one runs several bounded DNS queries on the server).
  async function fillDomainHealth(rows, view) {
    const queue = rows.slice(0, 50);
    for (const row of queue) row.health = "…";
    view.update();
    const worker = async () => {
      for (let row = queue.shift(); row; row = queue.shift()) {
        if (!view.element.isConnected) return;
        try {
          const result = await api(`/dns-health?domain=${encodeURIComponent(row.name)}`);
          row.health = result.score ? `${result.score.grade} (${result.score.points})` : "-";
          row.checks = result.checks;
        } catch {
          row.health = "-";
        }
        if (!view.element.isConnected) return;
        view.update();
        if (String(state.selectedId) === String(row.id)) view.showDetail();
      }
    };
    await Promise.all([worker(), worker(), worker()]);
  }

  function domainDialog(row) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const name = field(wrapper, "Domain", input("text", row ? row.name : ""));
    name.readOnly = Boolean(row);
    const disabled = !(row && domainSession())
      ? checkbox(wrapper, "Disabled (reject mail for this domain)", row ? row.domain.disabled : false)
      : null;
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
          if (!(row && domainSession()) && disabled) {
            await api("/domains", "POST", { name: name.value.trim(), disabled: disabled.checked });
          }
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

  // Quota warning thresholds, the same as the server's notice mails.
  function quotaLevel(used, limit) {
    if (!limit) return 0;
    const percent = (Number(used) * 100) / Number(limit);
    return percent >= 95 ? 95 : percent >= 80 ? 80 : 0;
  }

  // "85 %" for a mailbox with a limit (statusClass colours it), "-" otherwise.
  function quotaPercent(usage) {
    if (!usage || !usage.limit_bytes) return "-";
    return `${Math.floor((Number(usage.used_bytes) * 100) / Number(usage.limit_bytes))} %`;
  }

  function lastActivity(box) {
    return box.last_seen ? `${fmtTime(box.last_seen)} (${box.last_seen_via})` : "-";
  }

  // Usage per address from GET /quota; empty when quotas are not configured.
  async function quotaUsage() {
    const data = await api("/quota").catch(() => null);
    const map = new Map();
    for (const user of (data && data.state && data.state.users) || []) map.set(String(user.address).toLowerCase(), user);
    return map;
  }

  // Run `action` for each row in turn (the admin API is rate limited), with a
  // progress line and a result per row: some may fail while others succeed.
  async function runBulk(title, rows, action) {
    const box = node("div");
    const status = node("p", "adm-dialog__text");
    const list = node("ul", "adm-bulk");
    box.append(status, list);
    const progress = (done) => (status.textContent = t("Working on {done} of {total}...", { done, total: rows.length }));
    progress(0);
    showDialog({ title, body: box, confirmLabel: "Close", onConfirm: () => true });
    let failed = 0;
    for (const [index, row] of rows.entries()) {
      let error = null;
      for (let attempt = 0; ; attempt += 1) {
        try {
          await action(row);
          error = null;
          break;
        } catch (caught) {
          error = caught;
          if (caught.status === 429 && attempt < 5) {
            await new Promise((resolve) => window.setTimeout(resolve, 2000));
            continue;
          }
          break;
        }
      }
      if (error && error.status === 401) return handleError(error);
      if (error) failed += 1;
      list.appendChild(node("li", error ? "adm-bulk__failed" : "", `${row.address}: ${error ? error.message : t("done")}`));
      progress(index + 1);
    }
    status.textContent = t("{ok} done, {failed} failed.", { ok: rows.length - failed, failed });
    render();
  }

  function signOutEverywhere(address) {
    showConfirm(
      "Sign out everywhere?",
      t("All webmail sessions of {address} end now (also passkey sign-ins). Not covered: mail apps using IMAP, SMTP, CalDAV/CardDAV or ActiveSync with a saved password keep working until the password is changed.", { address }),
      "Sign out everywhere",
      async () => {
        try {
          const result = await api(`/mailboxes/${encodeURIComponent(address)}/signout`, "POST");
          toast(t("{count} session(s) ended.", { count: result.sessions + result.session_passwords }));
        } catch (error) {
          handleError(error);
          return false;
        }
      }
    );
  }

  // Sign in as this user: the webmail opens in a new tab with a one-time code
  // (60 s, in the URL fragment), traded there for a 1-hour session.
  function impersonate(address) {
    showConfirm(
      "Sign in as this user?",
      t("The webmail opens in a new tab, signed in as {address} for at most one hour, with full access to the mail. Password, passkeys, app passwords and sessions stay locked. The audit log records it; the user is not notified.", { address }),
      "Sign in as this user",
      async () => {
        // Opened on the click itself, so a popup blocker lets it through.
        const tab = window.open("", "_blank");
        if (tab) tab.opener = null;
        try {
          const result = await api(`/mailboxes/${encodeURIComponent(address)}/impersonate`, "POST");
          if (!tab) return toast("Allow pop-ups for this page, then try again.", "warning");
          tab.location.href = `/web/#impersonate=${result.code}`;
        } catch (error) {
          if (tab) tab.close();
          handleError(error);
          return false;
        }
      }
    );
  }

  // Phone setup: a one-time configuration profile link as a QR code (iPhone,
  // iPad) and the manual settings with their own QR code (Android).
  function qrImage(svg, label) {
    const image = node("img", "adm-qr");
    image.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
    image.alt = t(label);
    image.width = 240;
    image.height = 240;
    return image;
  }

  function deviceSetup(pane, create) {
    pane.appendChild(node("div", "adm-form__notice", t("The profile is not signed, so iOS shows it as \"Unverified\". Without an app password it contains no password: the device asks for it.")));
    const form = node("div", "adm-form");
    const kind = document.createElement("select");
    kind.className = "mt-select";
    for (const [value, label] of [["imap", "Mail, calendar and contacts (IMAP, CalDAV, CardDAV)"], ["exchange", "Exchange ActiveSync"]]) {
      const option = node("option", "", t(label));
      option.value = value;
      kind.appendChild(option);
    }
    field(form, "Account type", kind);
    const withPassword = checkbox(form, "Create an app password for this device", false);
    const warning = node("div", "adm-form__notice", t("The profile then contains a new app password: hand it only to the mailbox owner's device."));
    warning.hidden = true;
    form.appendChild(warning);
    withPassword.addEventListener("change", () => {
      warning.hidden = !withPassword.checked;
    });
    const result = node("div");
    // One request at a time, and the account type is fixed while it runs, so no
    // reply (and no app password in it) is ever discarded.
    const busy = (on) => {
      for (const control of [kind, ...actions.querySelectorAll("button")]) control.disabled = on;
    };
    const request = async () => {
      const body = { exchange: kind.value === "exchange", app_password: withPassword.checked };
      // Cleared before the request: one app password per click.
      withPassword.checked = false;
      warning.hidden = true;
      busy(true);
      try {
        const data = await create(body);
        if (data.app_password) toast(t("App password \"{name}\" created. It is only in this profile.", { name: data.app_password.name }));
        return data;
      } finally {
        busy(false);
      }
    };
    // Only the latest request for the current account type is shown.
    let generation = 0;
    kind.addEventListener("change", () => {
      generation += 1;
      result.replaceChildren();
    });
    const actions = node("div", "adm-form__actions");
    actions.append(
      button("Show QR code", "mt-btn mt-btn--primary", async () => {
        const seq = ++generation;
        try {
          const data = await request();
          if (seq !== generation) return;
          result.replaceChildren();
          const apple = section("iPhone and iPad");
          apple.append(
            qrImage(data.qr, "QR code for the iPhone and iPad profile"),
            node("p", "adm-field__help", t("Scan with the camera within {minutes} minutes. The link works once.", { minutes: Math.round(data.expires_in / 60) }))
          );
          const android = section("Android and other apps");
          const m = data.manual;
          const rows = [["Email address", m.email], ["Username", m.username]];
          if (m.imap) rows.push(["IMAP", `${m.imap.host}:${m.imap.port} (${m.imap.security})`]);
          if (m.smtp) rows.push(["SMTP", `${m.smtp.host}:${m.smtp.port} (${m.smtp.security})`]);
          if (m.dav) rows.push(["CalDAV/CardDAV", m.dav]);
          if (m.activesync) rows.push(["ActiveSync server", m.activesync]);
          detailSection(android, "Manual settings", rows);
          android.append(qrImage(data.manual_qr, "QR code with the manual settings"));
          result.append(apple, android);
        } catch (error) {
          handleError(error);
        }
      }),
      button("Download profile", "mt-btn", async () => {
        try {
          // A fresh link, so the QR code shown stays usable.
          const data = await request();
          const link = node("a");
          link.href = data.path;
          link.download = "rmail.mobileconfig";
          document.body.appendChild(link);
          link.click();
          link.remove();
        } catch (error) {
          handleError(error);
        }
      })
    );
    form.appendChild(actions);
    pane.append(form, result);
  }

  async function loadMailboxes(main) {
    if (state.mailbox) return loadMailboxDetail(main, state.mailbox);
    const [data, usage] = await Promise.all([api("/mailboxes"), quotaUsage()]);
    const rows = (data.mailboxes || []).map((box) => ({
      id: box.address,
      name: box.name || box.address.split("@")[0],
      address: box.address,
      type: t(box.resource ? box.resource : box.redirect_only ? "forward only" : box.redirect_to ? "mailbox + forward" : "mailbox"),
      quota: quotaPercent(usage.get(String(box.address).toLowerCase())),
      activity: lastActivity(box),
      state: box.disabled ? "disabled" : box.expired ? "expired" : "active",
      box,
    }));
    const checked = new Set();
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    // Bulk actions use only currently visible checked rows, else the selected one.
    const targets = () => {
      const list = rows.filter(matchesSearch).filter((row) => checked.has(row.id));
      if (list.length) return list;
      return selected() ? [selected()] : [];
    };
    const need = (run) => () => {
      const list = targets();
      if (!list.length) return toast("Select a mailbox first.", "warning");
      run(list);
    };
    const remove = (list) => {
      const wrapper = node("div", "adm-form adm-form--dialog");
      const names = list.map((row) => row.address);
      const forwarders = rows.filter((row) => row.box.redirect_to && names.some((name) => row.box.redirect_to.split(",").map((m) => m.trim()).includes(name)));
      wrapper.appendChild(node("p", "adm-dialog__text", t("{count} address(es) will be deleted:", { count: list.length })));
      const items = node("ul", "adm-bulk");
      for (const name of names.slice(0, 10)) items.appendChild(node("li", "", name));
      if (names.length > 10) items.appendChild(node("li", "", t("and {count} more", { count: names.length - 10 })));
      wrapper.appendChild(items);
      wrapper.appendChild(node("p", "adm-dialog__text", t("They can no longer sign in or receive mail. Stored messages are kept for 30 days, then deleted. Calendars, contacts, filters, quarantine entries and shared access are removed.")));
      if (forwarders.length) wrapper.appendChild(node("p", "adm-form__notice", t("Still forwarding to them: {list}", { list: forwarders.map((row) => row.address).join(", ") })));
      const word = field(wrapper, t("Type {word} to confirm", { word: "DELETE" }), input("text", ""));
      showDialog({
        title: "Delete mailboxes?",
        body: wrapper,
        confirmLabel: "Delete",
        danger: true,
        onConfirm: () => {
          if (word.value.trim() !== "DELETE") {
            toast(t("Type {word} to confirm", { word: "DELETE" }), "warning");
            return false;
          }
          state.selectedId = null;
          window.setTimeout(() => runBulk("Delete mailboxes", list, (row) => api(`/mailboxes/${encodeURIComponent(row.address)}`, "DELETE")), 0);
          return true;
        },
      });
    };
    const setState = (disabled) => (list) =>
      runBulk(disabled ? "Disable mailboxes" : "Enable mailboxes", list, (row) => api("/mailboxes", "POST", { address: row.address, disabled }));
    const setQuota = (list) => {
      const wrapper = node("div", "adm-form adm-form--dialog");
      const limit = field(wrapper, "Limit (MB)", input("number", ""), t("For {count} mailbox(es).", { count: list.length }));
      limit.min = "1";
      showDialog({
        title: "Set quota",
        body: wrapper,
        confirmLabel: "Save",
        onConfirm: () => {
          const megabytes = Number(limit.value);
          if (!Number.isFinite(megabytes) || megabytes < 1) {
            toast("Enter a limit of at least 1 MB.", "warning");
            return false;
          }
          window.setTimeout(() => runBulk("Set quota", list, (row) => api("/quota/user", "POST", { address: row.address, limit_bytes: Math.round(megabytes * 1048576) })), 0);
          return true;
        },
      });
    };
    // One update of the group: its member list plus the chosen addresses.
    const addToGroup = (list) => {
      const groups = rows.filter((row) => row.box.redirect_only);
      if (!groups.length) return toast("Create an alias or group first.", "warning");
      const wrapper = node("div", "adm-form adm-form--dialog");
      const choice = document.createElement("select");
      choice.className = "mt-select";
      for (const group of groups) {
        const option = node("option", "", group.address);
        option.value = group.address;
        choice.appendChild(option);
      }
      field(wrapper, "Alias or group", choice, t("Adds {count} address(es) as members.", { count: list.length }));
      showDialog({
        title: "Add to group",
        body: wrapper,
        confirmLabel: "Add",
        onConfirm: () => {
          const group = groups.find((row) => row.address === choice.value);
          // Re-read the members just before writing, so a member another admin
          // added since this page loaded is kept.
          const add = async (row) => {
            const domain = row.address.split("@")[1];
            const fresh = ((await api(`/mailboxes?domain=${encodeURIComponent(domain)}`)).mailboxes || []).find((box) => box.address === row.address);
            if (!fresh) throw new Error(t("The group no longer exists."));
            const members = (fresh.redirect_to || "").split(",").map((m) => m.trim()).filter(Boolean);
            for (const item of list) if (item.address !== row.address && !members.includes(item.address)) members.push(item.address);
            return api("/mailboxes", "POST", { address: row.address, redirect_to: members.join(",") });
          };
          window.setTimeout(() => runBulk("Add to group", [group], add), 0);
          return true;
        },
      });
    };
    const empty = () => {
      const row = selected();
      if (!row) return toast("Select a mailbox first.", "warning");
      showConfirm("Empty mailbox?", `Every message in every folder of ${row.address} is removed. The mailbox, its folders and settings stay. Removed messages are kept on the server for 30 days, then deleted.`, "Empty", async () => {
        try {
          const result = await api(`/mailboxes/${encodeURIComponent(row.address)}/empty`, "POST", { confirm: true });
          toast(`${result.moved} message(s) removed from ${row.address}.`);
        } catch (error) {
          handleError(error);
          return false;
        }
      });
    };
    const open = () => {
      const row = selected();
      if (!row) return toast("Select a mailbox first.", "warning");
      state.mailbox = row.address;
      render();
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          { label: "Open", icon: "View", run: open },
          ...(canWrite()
            ? [
                { label: "New", icon: "Add", run: () => mailboxDialog() },
                { label: "Edit", icon: "Edit", run: () => (selected() ? mailboxDialog(selected()) : toast("Select a mailbox first.", "warning")) },
                { label: "Enable", icon: "CheckMark", run: need(setState(false)) },
                { label: "Disable", icon: "Blocked", run: need(setState(true)) },
                { label: "Set quota", icon: "Database", run: need(setQuota) },
                { label: "Add to group", icon: "Group", run: need(addToGroup) },
                { label: "Delete", icon: "Delete", run: need(remove) },
                { label: "Sign out everywhere", icon: "SignOut", run: () => (selected() ? signOutEverywhere(selected().address) : toast("Select a mailbox first.", "warning")) },
                ...(!domainSession()
                  ? [
                      { label: "Empty", icon: "Archive", run: empty },
                      { label: "Import CSV", icon: "Upload", run: importDialog },
                    ]
                  : []),
              ]
            : []),
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "name", label: "Display name", width: "18%" },
        { key: "address", label: "Email address", width: "26%" },
        { key: "type", label: "Type", width: "14%" },
        { key: "quota", label: "Quota", width: "9%", status: true },
        { key: "activity", label: "Last activity", width: "20%" },
        { key: "state", label: "State", status: true },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.name, row.address, row.state);
        const used = usage.get(String(row.address).toLowerCase());
        detailSection(pane, "mailbox", [
          ["Type", row.type],
          ["Forwards to", row.box.redirect_to || "-"],
          ["Quota", used && used.limit_bytes ? `${fmtBytes(used.used_bytes)} / ${fmtBytes(used.limit_bytes)} (${row.quota})` : "-"],
          ["Last activity", row.activity],
          ["Domain admin", t(row.box.domain_admin ? "Yes" : "No")],
          ["Password set", t(row.box.has_password ? "Yes" : "No")],
        ]);
        if (used && quotaLevel(used.used_bytes, used.limit_bytes)) pane.appendChild(node("div", "adm-form__notice", t("This mailbox is {percent} full.", { percent: row.quota })));
        const more = node("div", "adm-details__more");
        more.appendChild(button("Open details", "mt-btn", open));
        pane.appendChild(more);
      },
      checked
    );
    main.appendChild(view.element);
  }

  // Mailbox detail page with tabs; every tab reads existing endpoints.
  async function loadMailboxDetail(main, address) {
    const path = `/mailboxes/${encodeURIComponent(address)}`;
    const [detail, usage] = await Promise.all([api(`${path}/detail`), quotaUsage()]);
    const box = detail.mailbox;
    const used = usage.get(String(address).toLowerCase());
    main.appendChild(
      toolbar([
        { label: "Back to mailboxes", icon: "ChevronLeft", run: () => { state.mailbox = null; render(); } },
        { label: "Refresh", icon: "Refresh", run: render },
        ...(canWrite()
          ? [
              { label: "Edit", icon: "Edit", run: () => mailboxDialog({ address, box }) },
              { label: "Sign out everywhere", icon: "SignOut", run: () => signOutEverywhere(address) },
            ]
          : []),
        ...(session.role === "admin" && !box.disabled && !box.redirect_only
          ? [{ label: "Sign in as this user", icon: "Contact", run: () => impersonate(address) }]
          : []),
      ])
    );
    const head = node("div", "adm-details");
    detailHead(head, box.name || address, address, box.disabled ? "disabled" : box.expired ? "expired" : "active");
    main.appendChild(head);
    if (used && quotaLevel(used.used_bytes, used.limit_bytes)) main.appendChild(node("div", "adm-form__notice", t("This mailbox is {percent} full.", { percent: quotaPercent(used) })));
    const adminOnly = (pane) => pane.appendChild(node("div", "adm-form__notice", t("Only full administrators can see this.")));
    const note = (pane, message) => pane.appendChild(node("div", "adm-form__notice", t(message)));
    const tabs = [
      ["Overview", (pane) => detailSection(pane, "overview", [
        ["Display name", box.name || "-"],
        ["Email address", address],
        ["State", t(box.disabled ? "disabled" : box.expired ? "expired" : "active")],
        ["Type", t(box.resource ? box.resource : box.redirect_only ? "forward only" : "mailbox")],
        ...(box.resource ? [["Capacity", box.capacity ? String(box.capacity) : "-"]] : []),
        ["Quota", used && used.limit_bytes ? `${fmtBytes(used.used_bytes)} / ${fmtBytes(used.limit_bytes)} (${quotaPercent(used)})` : used ? fmtBytes(used.used_bytes) : "-"],
        ["Created", detail.created ? fmtTime(detail.created) : t("unknown")],
        ["Last activity", lastActivity(box)],
        ["Expires", box.expires_at ? fmtTime(box.expires_at) : "-"],
      ])],
      ["Aliases", (pane) => {
        if (!detail.aliases.length) return note(pane, "No alias or group delivers to this mailbox.");
        pane.appendChild(buildTable(
          [{ key: "address", label: "Email address" }, { key: "kind", label: "Type" }, { key: "state", label: "State", status: true }],
          detail.aliases.map((alias) => ({ address: alias.address, kind: alias.redirect_only ? (alias.members > 1 ? "distribution group" : "alias") : "mailbox + forward", state: alias.disabled ? "disabled" : "active" }))
        ));
      }],
      ["Forwarding", (pane) => detailSection(pane, "forwarding", [
        ["Forwards to", box.redirect_to || "-"],
        ["Keeps a copy", box.redirect_to ? (box.redirect_only ? "No" : "Yes") : "-"],
      ])],
      ["Rules", (pane) => {
        if (!detail.sieve.configured) return note(pane, "Filter scripts are not stored on this server (SIEVE_STORE_DIR is not set).");
        if (!detail.sieve.script) return note(pane, "This mailbox has no inbox rules or filter script.");
        note(pane, "Read-only: the user edits inbox rules in the webmail settings.");
        pane.appendChild(node("pre", "adm-log", detail.sieve.script));
      }],
      ["Devices", async (pane) => {
        if (domainSession()) return adminOnly(pane);
        const data = await api("/mobile/devices").catch(() => null);
        const devices = ((data && data.devices) || []).filter((d) => String(d.address).toLowerCase() === address.toLowerCase());
        if (!devices.length) return note(pane, "No phone or tablet syncs this mailbox over ActiveSync.");
        pane.appendChild(buildTable(
          [{ key: "device", label: "Device" }, { key: "type", label: "Type" }, { key: "lastSeen", label: "Last sync" }, { key: "state", label: "State", status: true }],
          devices.map((d) => ({ device: d.device, type: d.device_type || "-", lastSeen: d.last_seen, state: d.blocked ? "blocked" : "allowed" }))
        ));
      }],
      ["Device setup", (pane) => {
        if (box.redirect_only) return note(pane, "Forward-only addresses have no mailbox to set up on a device.");
        deviceSetup(pane, (body) => api(`${path}/device-setup`, "POST", body));
      }],
      ["Sign-ins", async (pane) => {
        if (domainSession()) return adminOnly(pane);
        const data = await api("/logins").catch(() => null);
        const records = ((data && data.records) || []).filter((r) => String(r.user).toLowerCase() === address.toLowerCase());
        note(pane, "IMAP and ManageSieve sign-ins since the last restart.");
        if (!records.length) return;
        pane.appendChild(buildTable(
          [{ key: "at", label: "Time" }, { key: "service", label: "Service" }, { key: "peer", label: "Client IP" }, { key: "outcome", label: "Result", status: true }],
          records.map((r) => ({ at: fmtTime(r.at), service: r.service, peer: r.peer, outcome: r.outcome === "success" ? "ok" : r.outcome }))
        ));
      }],
      ["Shared access", (pane) => {
        note(pane, "People listed here open this mailbox read-only in their webmail (mailbox switcher at the top). They cannot send as it or change its messages.");
        if (box.redirect_only) return note(pane, "Forward-only addresses have no mailbox to share.");
        for (const member of detail.shares) {
          const row = node("div", "adm-details__field");
          row.append(node("div", "adm-details__value", member));
          if (canWrite()) {
            row.appendChild(button("Remove", "mt-btn", async () => {
              try {
                await api(`${path}/shares/${encodeURIComponent(member)}`, "DELETE");
                toast("Access removed.");
                render();
              } catch (error) {
                handleError(error);
              }
            }));
          }
          pane.appendChild(row);
        }
        if (canWrite()) {
          const form = node("div", "adm-form");
          const member = field(form, "Give access to", input("email", ""), "Address of another mailbox.");
          const actions = node("div", "adm-form__actions");
          actions.appendChild(button("Grant access", "mt-btn mt-btn--primary", async () => {
            try {
              await api(`${path}/shares`, "POST", { member: member.value.trim() });
              toast("Access granted.");
              render();
            } catch (error) {
              handleError(error);
            }
          }));
          form.appendChild(actions);
          pane.appendChild(form);
        }
        if (detail.can_open.length) detailSection(pane, "this mailbox can open", detail.can_open.map((name) => ["", name]));
      }],
      ["App passwords", async (pane) => {
        note(pane, "Extra passwords for mail apps (IMAP, SMTP, calendars and contacts, ActiveSync). They never open the webmail. Revoking one stops only the app that uses it.");
        if (box.redirect_only) return note(pane, "Forward-only addresses have no mailbox to sign in to.");
        const data = await api(`${path}/app-passwords`);
        const list = data.app_passwords || [];
        if (list.length) {
          for (const entry of list) {
            const row = node("div", "adm-details__field");
            const info = t("{name} - created {created}, last used {used}", { name: entry.name, created: fmtTime(entry.created), used: entry.last_used ? fmtTime(entry.last_used) : t("never") });
            row.append(node("div", "adm-details__value", info));
            if (canWrite()) {
              row.appendChild(button("Revoke", "mt-btn", () => {
                showConfirm("Revoke app password?", t("The app using \"{name}\" stops signing in.", { name: entry.name }), "Revoke", async () => {
                  try {
                    await api(`${path}/app-passwords/${entry.id}`, "DELETE");
                    toast("App password revoked.");
                    render();
                  } catch (error) {
                    handleError(error);
                    return false;
                  }
                });
              }));
            }
            pane.appendChild(row);
          }
        } else {
          note(pane, "No app passwords.");
        }
        if (canWrite()) {
          const form = node("div", "adm-form");
          const name = field(form, "Name", input("text", ""), "Which app or device it is for, for example \"phone\".");
          const actions = node("div", "adm-form__actions");
          actions.appendChild(button("Create app password", "mt-btn mt-btn--primary", async () => {
            try {
              const result = await api(`${path}/app-passwords`, "POST", { name: name.value.trim() });
              showConfirm("Copy the app password now", t("{password}\n\nEnter it in the app instead of the mailbox password. It will not be shown again.", { password: result.password }), "Done", () => true, false);
              render();
            } catch (error) {
              handleError(error);
            }
          }));
          form.appendChild(actions);
          pane.appendChild(form);
        }
      }],
    ];
    const bar = node("div", "adm-secnav");
    bar.setAttribute("role", "tablist");
    const panel = node("div", "adm-page");
    panel.setAttribute("role", "tabpanel");
    main.append(bar, panel);
    // Each load fills its own container; a slower earlier tab is dropped.
    let shown = 0;
    const show = async (index) => {
      const seq = ++shown;
      [...bar.children].forEach((tab, i) => {
        tab.classList.toggle("is-selected", i === index);
        tab.setAttribute("aria-selected", String(i === index));
      });
      panel.replaceChildren(node("div", "adm-listempty", t("Loading...")));
      const pane = node("div");
      try {
        await tabs[index][1](pane);
      } catch (error) {
        if (seq === shown) handleError(error, pane);
      }
      if (seq === shown) panel.replaceChildren(pane);
    };
    tabs.forEach(([label], index) => {
      const tab = button(label, "adm-secnav__item", () => show(index));
      tab.setAttribute("role", "tab");
      bar.appendChild(tab);
    });
    await show(0);
  }

  const SVG_NS = "http://www.w3.org/2000/svg";
  const CHART_COLORS = ["#0078d4", "#107c10", "#d83b01", "#8764b8", "#a4262c", "#008272"];

  function svg(tag, attributes) {
    const element = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attributes || {})) element.setAttribute(key, String(value));
    return element;
  }

  // Grouped bars, one group per x value (a day by default); a table of the
  // same values follows for screen readers and copying.
  function barChart(title, days, series, format = (day) => day.slice(5)) {
    const box = section(title);
    const width = 760;
    const height = 220;
    const pad = { left: 44, right: 12, top: 12, bottom: 36 };
    // Four whole-number steps, so no two axis labels repeat.
    const step = Math.max(1, Math.ceil(Math.max(0, ...series.flatMap((s) => s.values)) / 4));
    const max = step * 4;
    const groupWidth = (width - pad.left - pad.right) / Math.max(1, days.length);
    const barWidth = Math.max(2, (groupWidth - 6) / series.length);
    const chart = svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": t(title), class: "adm-chart" });
    const every = Math.ceil(days.length / 12);
    for (let i = 0; i <= 4; i += 1) {
      const y = pad.top + ((height - pad.top - pad.bottom) * i) / 4;
      chart.appendChild(svg("line", { x1: pad.left, x2: width - pad.right, y1: y, y2: y, class: "adm-chart__grid" }));
      const label = svg("text", { x: pad.left - 6, y: y + 4, "text-anchor": "end", "font-size": 10, class: "adm-chart__axis" });
      label.textContent = String(step * (4 - i));
      chart.appendChild(label);
    }
    days.forEach((day, d) => {
      const x0 = pad.left + d * groupWidth + 3;
      series.forEach((s, k) => {
        const value = s.values[d] || 0;
        const h = ((height - pad.top - pad.bottom) * value) / max;
        const bar = svg("rect", { x: x0 + k * barWidth, y: height - pad.bottom - h, width: barWidth - 1, height: h, fill: CHART_COLORS[k % CHART_COLORS.length] });
        const tip = svg("title");
        tip.textContent = `${day} ${t(s.label)}: ${value}`;
        bar.appendChild(tip);
        chart.appendChild(bar);
      });
      if (d % every) return;
      const label = svg("text", { x: x0 + groupWidth / 2 - 3, y: height - pad.bottom + 14, "text-anchor": "middle", "font-size": 10, class: "adm-chart__axis" });
      label.textContent = format(day);
      chart.appendChild(label);
    });
    box.appendChild(chart);
    const legend = node("div", "adm-chart__legend");
    series.forEach((s, k) => {
      const item = node("span", "adm-chart__key");
      const swatch = svg("svg", { width: 10, height: 10, "aria-hidden": "true" });
      swatch.appendChild(svg("rect", { width: 10, height: 10, fill: CHART_COLORS[k % CHART_COLORS.length] }));
      item.append(swatch, document.createTextNode(` ${t(s.label)} (${s.values.reduce((a, b) => a + b, 0)})`));
      legend.appendChild(item);
    });
    box.appendChild(legend);
    const details = node("details", "adm-chart__table");
    details.appendChild(node("summary", "", t("Show as table")));
    const columns = [{ key: "x", label: "Time" }, ...series.map((s, k) => ({ key: `s${k}`, label: s.label }))];
    details.appendChild(buildTable(columns, days.map((day, d) => Object.fromEntries([["x", day], ...series.map((s, k) => [`s${k}`, s.values[d] || 0])]))));
    box.appendChild(details);
    return box;
  }

  async function loadOrganization(main) {
    const org = await api("/organization");
    const form = node("div", "adm-form");
    const name = field(form, "Organization name", input("text", org.name || ""), "Shown in the web mail header and on the quarantine page.");
    const support = field(form, "Help contact", input("text", org.support || ""), "An address or link users can contact for help.");
    const language = field(form, "Default language", input("text", org.language || ""), "For example de-AT or en-GB.");
    const timezone = field(form, "Time zone", input("text", org.timezone || ""), "For example Europe/Vienna.");
    const save = node("button", "mt-btn mt-btn--primary", t("Save"));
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
    if (canWrite()) form.appendChild(actions);
    main.appendChild(form);
  }

  const traceFilter = { sender: "", recipient: "", message_id: "", ip: "", from: "", to: "", mailbox: "", days: "7" };

  // datetime-local value (browser time) -> Unix seconds for the trace API.
  const unixSeconds = (value) => (value ? String(Math.floor(new Date(value).getTime() / 1000)) : "");

  // "3 min after the first event" style offsets for the timeline.
  function offset(seconds) {
    if (seconds < 60) return t("+{n} s", { n: seconds });
    if (seconds < 3600) return t("+{n} min", { n: Math.round(seconds / 60) });
    if (seconds < 86400) return t("+{n} h", { n: Math.round(seconds / 360) / 10 });
    return t("+{n} days", { n: Math.round(seconds / 8640) / 10 });
  }

  // Every event of one message as a vertical timeline in the detail pane.
  async function traceTimeline(pane, messageId) {
    const section = node("section", "adm-details__section");
    section.appendChild(node("h4", "", t("Timeline")));
    const status = node("p", "adm-hint", t("Loading..."));
    section.appendChild(status);
    pane.appendChild(section);
    let data;
    try {
      data = await api(`/trace/timeline?${new URLSearchParams({ message_id: messageId })}`);
    } catch (error) {
      status.textContent = error.message;
      return;
    }
    status.textContent = t("State: {state}", { state: t(data.state) });
    const list = node("ol", "adm-timeline");
    const first = data.events.length ? Date.parse(data.events[0].at) : 0;
    for (const event of data.events) {
      const item = node("li", "adm-timeline__item");
      item.dataset.state = event.event;
      const when = node("div", "adm-timeline__when", `${event.at.replace("T", " ").replace("Z", " UTC")} (${offset(Math.round((Date.parse(event.at) - first) / 1000))})`);
      const what = node("div", "adm-timeline__what", `${t(event.event)} - ${event.direction}${event.recipients.length ? `: ${event.recipients.join(", ")}` : ""}`);
      item.append(when, what);
      if (event.why) item.appendChild(node("div", "adm-timeline__why", t(event.why)));
      if (event.detail) item.appendChild(node("div", "adm-timeline__detail", event.detail));
      list.appendChild(item);
    }
    section.appendChild(list);
  }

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
      add("ip", "Client IP");
      add("from", "From", "datetime-local");
      add("to", "Before", "datetime-local");
    }
    const days = document.createElement("select");
    days.className = "mt-select";
    for (const value of ["1", "7", "14", "30"]) {
      const option = node("option", "", t(value === "1" ? "{count} day" : "{count} days", { count: value }));
      option.value = value;
      option.selected = value === traceFilter.days;
      days.appendChild(option);
    }
    field(form, "Period", days);
    const search = node("button", "mt-btn mt-btn--primary", t("Search"));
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
        main.appendChild(node("div", "adm-listempty", t("Enter a mailbox to see its delivery reports.")));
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
      events = (await query({
        sender: traceFilter.sender,
        recipient: traceFilter.recipient,
        message_id: traceFilter.message_id,
        ip: traceFilter.ip,
        from: unixSeconds(traceFilter.from),
        to: unixSeconds(traceFilter.to),
      })).events;
    }
    const rows = events.map((event, index) => ({
      id: index,
      at: event.at.replace("T", " ").replace("Z", ""),
      state: event.event,
      direction: event.direction,
      sender: event.sender,
      recipients: event.recipients.join(", "),
      why: event.why ? t(event.why) : "",
      subject: event.subject || "(no subject)",
      event,
    }));
    const view = listView(
      [
        { key: "at", label: "Time (UTC)", width: "14%" },
        { key: "state", label: "Event", width: "9%", status: true },
        { key: "sender", label: "Sender", width: "17%" },
        { key: "recipients", label: "Recipients", width: "18%" },
        { key: "why", label: "Why", width: "24%" },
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
          ["Client IP", row.event.client_ip || "-"],
          ["Message-ID", row.event.message_id || "-"],
          ["Why", row.why || "-"],
          ["Details", row.event.detail || "-"],
        ]);
        // Refusals before DATA have no Message-ID; domain admins cannot read timelines.
        if (row.event.message_id && !domainSession()) traceTimeline(pane, row.event.message_id);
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
    if (which === "malware") host.appendChild(await attachmentFilterPanel());
    if (which === "classifier") host.appendChild(await observedPanel());
  }

  const VERDICT_LABELS = ["clean", "suspect", "spam", "phishing", "unavailable"];

  async function observedPanel() {
    const panel = section("observe-mode verdicts");
    let data;
    try {
      data = await api("/antispam/observed");
    } catch (error) {
      if (!error.notConfigured) throw error;
      return panel;
    }
    const entries = data.entries || [];
    panel.appendChild(node("div", "adm-form__notice", t("The last {limit} verdicts of the classifier in observe mode (ANTISPAM_MODE=observe), kept in memory since the last restart. Only sender, recipient, subject, label and scores are kept, never the message body.", { limit: data.limit })));
    const form = node("div", "adm-form");
    const filter = document.createElement("select");
    filter.className = "mt-select";
    for (const value of ["", ...VERDICT_LABELS]) {
      const option = node("option", "", value || t("All labels"));
      option.value = value;
      filter.appendChild(option);
    }
    field(form, "Label", filter);
    panel.appendChild(form);
    const score = (value) => (value === null || value === undefined ? "-" : Number(value).toFixed(3));
    const rows = entries.map((entry, index) => ({
      id: `observed-${index}`,
      at: new Date(Number(entry.at_ms)).toLocaleString(),
      sender: entry.sender || "-",
      recipient: entry.recipients > 1 ? `${entry.recipient} (+${entry.recipients - 1})` : entry.recipient || "-",
      subject: entry.subject || "-",
      label: entry.label,
      scores: `spam ${score(entry.spam)} · phishing ${score(entry.phishing)}${entry.llm_risk === null || entry.llm_risk === undefined ? "" : ` · LLM ${entry.llm_risk}`}`,
      latency: `${entry.elapsed_ms} ms`,
    }));
    const columns = [
      { key: "at", label: "Time", width: "15%" },
      { key: "sender", label: "Sender", width: "17%" },
      { key: "recipient", label: "Recipient", width: "17%" },
      { key: "subject", label: "Subject", width: "19%" },
      { key: "label", label: "Label", width: "9%", status: true },
      { key: "scores", label: "Scores", width: "16%" },
      { key: "latency", label: "Time taken" },
    ];
    const tableHost = node("div");
    const draw = () => {
      tableHost.textContent = "";
      const visible = rows.filter((row) => !filter.value || row.label === filter.value);
      tableHost.appendChild(visible.length ? buildTable(columns, visible) : node("div", "adm-listempty", t("There are no items to show.")));
    };
    filter.addEventListener("change", draw);
    draw();
    panel.appendChild(tableHost);
    panel.appendChild(simulationPanel(entries, data.thresholds));
    return panel;
  }

  // Mirrors the classifier policy on the raw scores: phishing at or above its
  // threshold is quarantined, otherwise max(spam, phishing) at or above the
  // spam threshold goes to Junk.
  function simulationPanel(entries, live) {
    const panel = section("threshold simulation");
    const form = node("div", "adm-form");
    form.appendChild(node("div", "adm-form__notice", t("How many of the verdicts above would go to Junk or quarantine at other classifier thresholds. An estimate from the raw classifier scores: the heuristic adjustment and the LLM opinion are not included.")));
    const number = (label, value) => {
      const control = input("number", value);
      control.step = "0.01";
      control.min = "0";
      control.max = "1";
      return field(form, label, control, "0 to 1.");
    };
    const junkAt = number("Junk from spam score", live ? live.spam : 0.65);
    const quarantineAt = number("Quarantine from phishing score", live ? live.phishing : 0.9);
    const result = node("div", "adm-form__notice");
    result.setAttribute("aria-live", "polite");
    const scored = entries.filter((entry) => typeof entry.spam === "number" && typeof entry.phishing === "number");
    const update = () => {
      const junkScore = Number(junkAt.value);
      const quarantineScore = Number(quarantineAt.value);
      let junk = 0;
      let quarantine = 0;
      for (const entry of scored) {
        if (entry.phishing >= quarantineScore) quarantine += 1;
        else if (Math.max(entry.spam, entry.phishing) >= junkScore) junk += 1;
      }
      result.textContent = t("Of {total} scored messages, {junk} would go to Junk, {quarantine} to quarantine and {inbox} to the inbox. {unscored} had no classifier score.", {
        total: scored.length,
        junk,
        quarantine,
        inbox: scored.length - junk - quarantine,
        unscored: entries.length - scored.length,
      });
    };
    junkAt.addEventListener("input", update);
    quarantineAt.addEventListener("input", update);
    update();
    form.appendChild(result);
    panel.appendChild(form);
    return panel;
  }

  async function bayesPanel() {
    const panel = section("Bayes statistics (rspamd)");
    let data;
    try {
      data = await api("/antispam/bayes");
    } catch (error) {
      // Only a signed-out session leaves the page; other errors stay in this panel.
      if (error.status === 401) throw error;
      data = { available: false, reason: error.notConfigured ? "not configured" : error.message };
    }
    if (!data.available) {
      panel.appendChild(node("div", "adm-listempty", t("Not available: {reason}.", { reason: t(data.reason || "not configured") })));
      return panel;
    }
    panel.appendChild(node("div", "adm-form__notice", t("Scanned: {scanned} · learned: {learned}. Users train the filter by moving mail into or out of Junk.", { scanned: text(data.scanned), learned: text(data.learned) })));
    const rows = (data.statfiles || []).map((file, index) => ({
      id: index,
      symbol: file.symbol || "-",
      type: file.type || "-",
      revision: text(file.revision),
      users: text(file.users),
    }));
    panel.appendChild(
      rows.length
        ? buildTable([
            { key: "symbol", label: "Class", width: "35%" },
            { key: "type", label: "Backend", width: "20%" },
            { key: "revision", label: "Learned messages", width: "25%" },
            { key: "users", label: "Users" },
          ], rows)
        : node("div", "adm-listempty", t("rspamd reports no Bayes statistics."))
    );
    return panel;
  }

  // The common attachment filter is a mail flow rule with a fixed name, so
  // it shows up (and can be fine-tuned) on the rules page too.
  const ATTACHMENT_RULE = "Common attachment filter";
  const RISKY_EXTENSIONS = "ace,ani,apk,app,appx,arj,bat,cab,cmd,com,deb,dex,dll,docm,elf,exe,hta,img,iso,jar,jnlp,js,jse,kext,lnk,lzh,msi,msix,pif,ps1,reg,scr,sh,sys,vb,vbe,vbs,vhd,vxd,wsc,wsf,wsh,xll,xlsm,z";

  async function attachmentFilterPanel() {
    const panel = section("common attachment filter");
    let rules = [];
    try {
      rules = (await api("/rules")).rules || [];
    } catch (error) {
      if (!error.notConfigured) throw error;
      panel.appendChild(node("div", "adm-listempty", t("Mail flow rules are not available on this server.")));
      return panel;
    }
    const existing = rules.find((rule) => rule.name === ATTACHMENT_RULE);
    const current = existing ? (existing.conditions.find((c) => c.type === "attachment_extension") || {}).extensions || [] : [];
    const form = node("div", "adm-form");
    const enabled = checkbox(form, "Reject inbound mail with these attachment types", existing ? existing.enabled : false);
    const list = document.createElement("textarea");
    list.className = "mt-textarea";
    list.rows = 3;
    list.value = (current.length ? current : RISKY_EXTENSIONS.split(",")).join(", ");
    field(form, "File extensions", list, "Comma-separated, without dots. Up to 50 extensions.");
    const save = node("button", "mt-btn mt-btn--primary", t("Save"));
    save.type = "button";
    save.addEventListener("click", async () => {
      const extensions = list.value.split(/[\s,;]+/).map((e) => e.replace(/^\./, "").trim().toLowerCase()).filter(Boolean).slice(0, 50);
      const body = {
        name: ATTACHMENT_RULE,
        priority: existing ? existing.priority : 5,
        enabled: enabled.checked,
        applies_to: "inbound",
        conditions: [{ type: "attachment_extension", extensions }],
        actions: [{ type: "reject", message: "Attachments of this type are not accepted" }],
        stop: true,
      };
      try {
        await api(existing ? `/rules/${existing.id}` : "/rules", existing ? "PUT" : "POST", body);
        toast("Attachment filter saved.");
        render();
      } catch (error) {
        if (error.status === 400) toast(error.message, "error");
        else handleError(error);
      }
    });
    if (canWrite()) form.appendChild(save);
    panel.appendChild(form);
    return panel;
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
    // Addresses blocked after repeated failures (limits: permissions > security).
    const blocked = await api("/logins/blocked").catch(() => ({ blocked: [] }));
    const panel = section("blocked addresses");
    const list = blocked.blocked || [];
    if (!list.length) panel.appendChild(node("div", "adm-listempty", t("No address is blocked. Repeated failed IMAP or ManageSieve sign-ins block an address; the limits are under permissions > security.")));
    for (const entry of list) {
      const line = node("div", "adm-blocked");
      line.append(document.createTextNode(`${entry.ip} until ${new Date(entry.until * 1000).toLocaleString()} `));
      const unblock = node("button", "mt-btn", t("Unblock"));
      unblock.type = "button";
      unblock.addEventListener("click", async () => {
        try {
          await api(`/logins/blocked?ip=${encodeURIComponent(entry.ip)}`, "DELETE");
          toast(`${entry.ip} unblocked.`);
          render();
        } catch (error) {
          handleError(error);
        }
      });
      line.appendChild(unblock);
      panel.appendChild(line);
    }
    main.appendChild(panel);
  }

  async function loadTraffic(main) {
    main.appendChild(toolbar([{ label: "Refresh", icon: "Refresh", run: render }]));
    const [traffic, status] = await Promise.all([
      api("/trace/traffic").catch((error) => (error.status === 401 ? Promise.reject(error) : null)),
      api("/status"),
    ]);
    if (traffic) {
      const hours = traffic.hourly || [];
      const days = traffic.daily || [];
      const pick = (rows, key) => rows.map((row) => Number(row[key] || 0));
      main.appendChild(barChart("messages per hour (24 hours, UTC)", hours.map((h) => h.at), [{ label: t("in"), values: pick(hours, "in") }, { label: t("out"), values: pick(hours, "out") }], (at) => at.slice(11, 13)));
      main.appendChild(barChart("messages per day (30 days)", days.map((d) => d.day), [{ label: t("in"), values: pick(days, "in") }, { label: t("out"), values: pick(days, "out") }]));
      main.appendChild(ratesPanel(days));
    } else {
      main.appendChild(node("div", "adm-listempty", t("Message trace is not available.")));
    }
    main.appendChild(topPanel());
    const buckets = (status.daily || []).slice().sort((a, b) => String(a.day).localeCompare(String(b.day)));
    main.appendChild(node("p", "adm-hint", t("The charts below count since the last restart (kept in memory).")));
    if (!buckets.length) {
      main.appendChild(node("div", "adm-listempty", t("No traffic recorded yet.")));
      return;
    }
    const dayKeys = buckets.map((b) => String(b.day));
    const series = (pairs) => pairs.map(([key, label]) => ({ label: t(label), values: buckets.map((b) => Number((b.values || {})[key] || 0)) }));
    main.appendChild(barChart("mail traffic", dayKeys, series([["smtp_messages", "received"], ["delivered", "delivered"], ["deferred", "deferred"], ["bounced", "bounced"]])));
    main.appendChild(barChart("spam and rejections", dayKeys, series([["smtp_spam", "spam"], ["quarantined", "quarantined"], ["smtp_rejected", "rejected"]])));
    main.appendChild(barChart("sign-ins", dayKeys, series([["auth_success", "successful"], ["auth_failure", "failed"]])));
  }

  // Share of inbound attempts rejected, quarantined and refused as a virus,
  // per day; junk is not part of the message trace.
  function ratesPanel(days) {
    const box = section("spam and virus rates (30 days)");
    const share = (part, whole) => (whole ? `${((part * 100) / whole).toFixed(1)} % (${part})` : "-");
    const rows = days.filter((d) => d.inbound).reverse().map((d) => ({
      day: d.day,
      inbound: d.inbound,
      rejected: share(d.rejected, d.inbound),
      quarantined: share(d.quarantined, d.inbound),
      virus: share(d.virus, d.inbound),
      junk: t("not recorded"),
    }));
    box.appendChild(node("p", "adm-hint", t("Of all inbound attempts. Rejected counts every reason (block lists, unknown recipients, spam score, virus), also refusals at MAIL FROM. Junk deliveries are not recorded in the message trace; the in-memory spam counter below has them since the last restart.")));
    box.appendChild(buildTable([
      { key: "day", label: "Day" },
      { key: "inbound", label: "Inbound attempts" },
      { key: "rejected", label: "Rejected" },
      { key: "quarantined", label: "Quarantined" },
      { key: "virus", label: "Virus" },
      { key: "junk", label: "Junk" },
    ], rows));
    if (!rows.length) box.appendChild(node("div", "adm-listempty", t("No messages recorded.")));
    return box;
  }

  const ALERT_RULES = { queue_jobs: "Queue backlog", queue_age: "Oldest queued message", disk: "Free disk space", certificate: "TLS certificate", sidecar_rspamd: "rspamd", sidecar_clamav: "ClamAV" };

  async function loadAlerts(main) {
    const data = await api("/alerts");
    const current = data.settings || {};
    const active = data.active || [];
    main.appendChild(statusPanel("active alerts", active.length ? active.map((item) => [ALERT_RULES[item.rule] || item.rule, item.message, "bad"]) : [["Status", t(current.enabled ? "no condition is breached" : "alerting is off"), ""]]));
    const form = node("form", "adm-form");
    form.addEventListener("submit", (event) => event.preventDefault());
    form.appendChild(node("div", "adm-form__intro", t("Checked every minute. One notice when a condition starts and one when it clears; a condition that starts again within the cooldown is announced only after it.")));
    const rules = node("div", "adm-form__section");
    rules.appendChild(node("h3", "", t("rules")));
    const enabled = checkbox(rules, "Alerting on", current.enabled);
    const number = (label, value, help) => {
      const control = field(rules, label, input("number", value ?? 0), help);
      control.min = "0";
      return control;
    };
    const jobs = number("Queue: more than this many messages", current.queue_max_jobs, "0 turns the rule off.");
    const age = number("Queue: oldest message older than (minutes)", current.queue_max_age_minutes, "0 turns the rule off.");
    const disk = number("Free disk space below (%)", current.disk_min_free_percent, "The data volume, 0 to 50. 0 turns the rule off.");
    const cert = number("Certificate expires in fewer than (days)", current.cert_min_days, "0 to 90. 0 turns the rule off.");
    const sidecars = checkbox(rules, "rspamd or ClamAV does not answer for 5 minutes", current.sidecars);
    rules.appendChild(node("p", "adm-hint", t("The classifier and LLM sidecar has no health check, so it is not monitored.")));
    const cooldown = number("Cooldown (minutes)", current.cooldown_minutes, "1 to 10080.");
    form.appendChild(rules);
    const channels = node("div", "adm-form__section");
    channels.appendChild(node("h3", "", t("channels")));
    const emails = field(channels, "Alert addresses", input("text", (current.emails || []).join(", ")), "Up to 10 addresses, separated by commas. Sent through the mail queue.");
    const webhook = field(channels, "Webhook URL", input("url", ""), current.webhook ? t("Saved for {host}. Leave empty to keep it, or enter a new URL to replace it.", { host: current.webhook }) : t("An https:// address that receives a JSON POST. It must resolve to a public IP address; redirects are not followed."));
    webhook.placeholder = "https://";
    const removeHook = current.webhook ? checkbox(channels, "Remove the saved webhook", false) : null;
    form.appendChild(channels);
    const result = node("div", "adm-hint");
    result.setAttribute("aria-live", "polite");
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Save", "mt-btn mt-btn--primary", async () => {
        const body = {
          enabled: enabled.checked,
          queue_max_jobs: Number(jobs.value),
          queue_max_age_minutes: Number(age.value),
          disk_min_free_percent: Number(disk.value),
          cert_min_days: Number(cert.value),
          sidecars: sidecars.checked,
          cooldown_minutes: Number(cooldown.value),
          emails: emails.value.split(/[\s,;]+/).filter(Boolean),
        };
        if (webhook.value.trim()) body.webhook_url = webhook.value.trim();
        else if (removeHook?.checked) body.webhook_url = "";
        try {
          await api("/alerts", "PUT", body);
          toast("Alert settings saved.");
          render();
        } catch (error) {
          if (error.status === 400) toast(error.message, "error");
          else handleError(error);
        }
      })
    );
    const test = button("Send test alert", "mt-btn", async () => {
      test.disabled = true;
      try {
        const done = await api("/alerts/test", "POST");
        result.replaceChildren(...(done.results || []).map((item) => node("div", "", `${item.channel}: ${item.ok ? t("sent") : t(item.error || "failed")}`)));
      } catch (error) {
        if (error.status === 400) toast(error.message, "error");
        else handleError(error);
      } finally {
        test.disabled = false;
      }
    });
    actions.append(test, result);
    if (canWrite()) form.appendChild(actions);
    main.appendChild(form);
  }

  // Read-only view of the running configuration; changes go through the
  // listed environment variable and a restart. Karma is edited live.
  async function loadSettings(main, key) {
    const data = await api("/settings");
    const rows = ((data.sections || {})[key] || []).map((item) => ({
      setting: item.label,
      value: item.value,
      env: item.env || "fixed",
    }));
    main.appendChild(node("div", "adm-form__notice", t("These settings come from the server's environment. To change one, set the listed variable and restart the server; \"fixed\" values are built in.")));
    main.appendChild(buildTable([
      { key: "setting", label: "Setting", width: "40%" },
      { key: "value", label: "Current value", width: "30%" },
      { key: "env", label: "Environment variable" },
    ], rows));
    if (key === "badconnections") await karmaPanels(main);
  }

  async function karmaPanels(main) {
    const data = await api("/karma");
    const settings = section("karma defer threshold");
    const form = node("div", "adm-form");
    const threshold = field(form, "Defer at score", input("number", String(data.defer_at)), "-1000 to -1. Bad HELO, missing reverse DNS, unknown recipients and rejections lower the score; accepted mail raises it. Saved here, it replaces MX_KARMA_DEFER.");
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Save", "mt-btn mt-btn--primary", async () => {
        try {
          await api("/karma/settings", "PUT", { defer_at: Number(threshold.value) });
          toast("Karma threshold saved.");
        } catch (error) {
          if (error.status === 400) toast(error.message, "error");
          else handleError(error);
        }
      })
    );
    if (canWrite()) form.appendChild(actions);
    settings.appendChild(form);
    main.appendChild(settings);

    const listBox = section("karma by address");
    const rows = (data.entries || []).map((entry) => ({
      id: entry.ip,
      ip: entry.ip,
      score: entry.score,
      state: entry.score <= data.defer_at ? "deferred" : "ok",
    }));
    const clear = () => {
      const row = rows.find((item) => String(item.id) === String(state.selectedId));
      if (!row) return toast("Select an address first.", "warning");
      showConfirm("Clear karma?", `${row.ip} starts again from a score of 0 and may connect at once.`, "Clear", async () => {
        try {
          await api(`/karma/${encodeURIComponent(row.ip)}`, "DELETE");
          state.selectedId = null;
          toast("Karma cleared.");
          render();
        } catch (error) {
          handleError(error);
          return false;
        }
      }, false);
    };
    listBox.appendChild(toolbar([
      { label: "Refresh", icon: "Refresh", run: render },
      ...(canWrite() ? [{ label: "Clear", icon: "Delete", run: clear }] : []),
    ], true, () => view.update()));
    const view = listView(
      [
        { key: "ip", label: "Client address", width: "45%" },
        { key: "score", label: "Score", width: "20%" },
        { key: "state", label: "State", status: true },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.ip, t("score {score}", { score: row.score }), row.state);
        detailSection(pane, "karma", [["Score", row.score], ["Defer threshold", data.defer_at]]);
      }
    );
    if (rows.length >= data.limit) view.status.appendChild(node("span", "", ` Showing the ${data.limit} lowest scores.`));
    listBox.appendChild(view.element);
    main.appendChild(listBox);
  }

  async function loadDiagnostics(main) {
    const form = node("form", "adm-form");
    const target = field(form, "Domain or IP address", input("text", ""), "For example example.com or 192.0.2.1.");
    target.maxLength = 253;
    target.autocomplete = "off";
    const actions = node("div", "adm-form__actions");
    const submit = button("Look up", "mt-btn mt-btn--primary");
    submit.type = "submit";
    actions.appendChild(submit);
    if (canWrite()) form.appendChild(actions);
    const results = node("div");
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const value = target.value.trim();
      if (!value) return toast("Enter a domain or an IP address.", "warning");
      submit.disabled = true;
      results.replaceChildren(node("div", "adm-listempty", t("Looking up...")));
      try {
        const data = await api(`/dns-lookup?target=${encodeURIComponent(value)}`);
        const rows = (data.records || []).flatMap((record) => {
          const values = record.error ? [`(${record.error})`] : record.values.length ? record.values : ["(none)"];
          return values.map((value) => ({ type: record.type, name: record.name, value }));
        });
        results.replaceChildren(buildTable([
          { key: "type", label: "Record", width: "12%" },
          { key: "name", label: "Name", width: "30%" },
          { key: "value", label: "Value" },
        ], rows));
      } catch (error) {
        if (error.status === 401) return handleError(error);
        results.replaceChildren(node("div", "adm-listempty", error.message));
      } finally {
        submit.disabled = false;
      }
    });
    main.append(form, results);
    window.setTimeout(() => target.focus(), 20);
  }

  // How to fix a failed DNS health check, by check name.
  const DNS_FIXES = {
    MX: "Publish an MX record for the domain that points at this server's hostname.",
    SPF: "Publish exactly one SPF TXT record that includes this server, for example the suggested record.",
    DKIM: "Create a DKIM key on the DKIM page and publish its TXT record exactly as shown.",
    DMARC: "Publish a _dmarc TXT record: start with p=none, then use p=quarantine or p=reject once SPF and DKIM pass.",
    PTR: "Ask your hosting or IP provider to set the reverse DNS (PTR) of the server IP to the mail hostname; the hostname must resolve back to that IP.",
    Blocklists: "Find out why the IP is listed (open relay, hacked account, spam), fix the cause, then request removal on the blocklist's website.",
  };
  const RECORD_STATE = { ok: "ok", mismatch: "warn", missing: "bad" };
  const LIST_STATE = { listed: "listed", clean: "not listed", refused: "check not possible via this resolver", error: "lookup failed" };

  async function copyValue(value) {
    try {
      await navigator.clipboard.writeText(value);
      toast("Record value copied.");
    } catch {
      toast("Copy failed; select the value manually.", "warning");
    }
  }

  function stateBadge(word, level) {
    const badge = node("span", `adm-grid__status${level ? ` adm-grid__status--${level}` : ""}`, t(word));
    return badge;
  }

  // The DNS wizard of one domain: score, checks with fixes, records to publish.
  function dnsWizard(result) {
    const box = node("div");
    const score = result.score ? `${result.score.grade} (${result.score.points}/100)` : "-";
    box.appendChild(buildMetrics([["Health score", score, result.resolver ? "Checks that could not run are left out." : "Set OUTBOUND_DNS_SERVER to check the published records."]]));
    const checks = section("checks");
    checks.appendChild(
      buildTable(
        [
          { key: "check", label: "Check", width: "12%" },
          { key: "state", label: "State", width: "10%", status: true },
          { key: "detail", label: "Finding" },
          { key: "fix", label: "How to fix" },
        ],
        result.checks.map((check) => ({
          check: check.name,
          state: check.status,
          detail: check.detail,
          fix: check.status === "ok" || check.status === "unknown" ? "" : t(DNS_FIXES[check.name] || ""),
        }))
      )
    );
    box.appendChild(checks);
    const records = section("records to publish");
    const table = node("table", "adm-grid");
    const head = document.createElement("tr");
    for (const label of ["Type", "Name", "Value", "Published now", "State", ""]) head.appendChild(node("th", "", label ? t(label) : ""));
    const thead = document.createElement("thead");
    thead.appendChild(head);
    const tbody = document.createElement("tbody");
    for (const record of result.publish) {
      const tr = document.createElement("tr");
      const cell = (value) => {
        const td = node("td", "", value);
        td.title = value;
        tr.appendChild(td);
        return td;
      };
      cell(record.optional ? `${record.type} (${t("optional")})` : record.type);
      cell(record.name);
      cell(record.value);
      cell(record.status === "unknown" || record.status === "unchecked" ? "-" : record.live.join("\n") || t("(none)"));
      const stateCell = node("td");
      stateCell.appendChild(stateBadge(record.status === "unchecked" ? "not checked" : record.status, RECORD_STATE[record.status]));
      tr.appendChild(stateCell);
      const copyCell = node("td");
      copyCell.appendChild(button("Copy", "mt-btn", () => copyValue(record.value)));
      tr.appendChild(copyCell);
      tbody.appendChild(tr);
    }
    table.append(thead, tbody);
    records.appendChild(table);
    for (const note of [
      "PTR records are set by whoever owns the IP address (your hosting or IP provider), not in the domain's zone.",
      "MTA-STS and TLS-RPT are not suggested: rmail does not serve an MTA-STS policy or collect TLS reports. DMARC has no rua= because rmail does not collect DMARC reports.",
    ]) {
      records.appendChild(node("p", "adm-hint", t(note)));
    }
    box.appendChild(records);
    return box;
  }

  const SETUP_STATE = { pass: "ok", warn: "warning", fail: "failed" };
  const MESSAGE_STATE = { pending: "pending", queued: "pending", deferred: "deferred", delivered: "delivered", failed: "failed" };

  // "Test setup": DNS, DKIM signature, certificate and an optional real test
  // message; the results replace `host`, the message state is polled ~2 minutes.
  // `options.domains` adds a domain choice; `options.inbound` preselects the inbound probe.
  function setupTestDialog(domain, host, options = {}) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    let choice;
    if (options.domains) {
      choice = document.createElement("select");
      choice.className = "mt-select";
      for (const name of options.domains) {
        const option = node("option", "", name);
        option.value = name;
        choice.appendChild(option);
      }
      choice.value = domain;
      field(wrapper, "Domain", choice);
      wrapper.appendChild(node("p", "adm-hint", t("Checks the domain with what this server sees itself; nothing is sent to outside checking services.")));
    } else {
      wrapper.appendChild(node("p", "adm-hint", t("Checks {domain} with what this server sees itself; nothing is sent to outside checking services.", { domain })));
    }
    const sendTo = field(wrapper, "Send a test message to", input("email", ""), "Optional: an address outside this server. The message is real mail; at most 5 per hour.");
    const from = field(wrapper, "Sender", input("email", ""), "Optional: an existing mailbox of the domain. Default: its postmaster address.");
    const inbound = checkbox(wrapper, "Also test receiving: send a probe to the domain's public MX (deleted on arrival)", options.inbound);
    showDialog({
      title: "Test setup",
      body: wrapper,
      confirmLabel: "Run test",
      onConfirm: async () => {
        const controller = discardSetupTest();
        const run = setupRun.generation;
        const current = () => run === setupRun.generation && host.isConnected;
        host.replaceChildren(node("div", "adm-listempty", t("Testing...")));
        let result;
        try {
          if (choice) domain = choice.value;
          result = await api("/setup-test", "POST", { domain, send_to: sendTo.value.trim() || undefined, from: from.value.trim() || undefined, inbound: inbound.checked }, controller.signal);
        } catch (error) {
          // A discarded run (newer run, other domain) shows nothing.
          if (!current()) return true;
          host.replaceChildren();
          handleError(error);
          return error.status === 401;
        }
        if (!current()) return true;
        const box = section("setup test");
        const rows = result.checks.map((check) => ({
          check: t(check.id),
          state: SETUP_STATE[check.status] || check.status,
          detail: check.detail,
          fix: check.status === "pass" ? "" : t(check.hint || DNS_FIXES[check.id] || ""),
        }));
        const columns = [
          { key: "check", label: "Check", width: "14%" },
          { key: "state", label: "State", width: "10%", status: true },
          { key: "detail", label: "Finding" },
          { key: "fix", label: "How to fix" },
        ];
        const tableHost = node("div");
        tableHost.appendChild(buildTable(columns, rows));
        box.appendChild(tableHost);
        host.replaceChildren(box);
        if (result.message) pollSetupMessage(result.message.id, rows, columns, tableHost, controller, current);
        return true;
      },
    });
  }

  // The latest setup run; a newer run or another domain discards the old one
  // and aborts its requests.
  const setupRun = { generation: 0, controller: null };
  function discardSetupTest() {
    setupRun.generation += 1;
    setupRun.controller?.abort();
    setupRun.controller = new AbortController();
    return setupRun.controller;
  }

  async function pollSetupMessage(id, rows, columns, tableHost, controller, current) {
    const row = { check: t("Delivery"), state: "pending", detail: t("Waiting for the delivery result..."), fix: "" };
    rows.push(row);
    const draw = () => tableHost.replaceChildren(buildTable(columns, rows));
    draw();
    let done = false;
    // At the deadline the in-flight request is aborted too.
    const deadline = window.setTimeout(() => controller.abort(), 120000);
    while (current() && !controller.signal.aborted) {
      try {
        const status = await api(`/setup-test/message/${encodeURIComponent(id)}`, "GET", undefined, controller.signal);
        if (!current()) break;
        row.state = MESSAGE_STATE[status.state] || status.state;
        const parts = [status.response, status.host ? t("via {host}", { host: status.host }) : ""].filter(Boolean);
        row.detail = parts.join(" ") || t("Waiting for the delivery result...");
        row.fix = status.state === "failed" || status.state === "deferred" ? t("Check the sender mailbox, sending limits and outbound rules, then the message trace for the delivery attempt.") : "";
        draw();
        if (status.done) {
          done = true;
          break;
        }
      } catch (error) {
        if (!current()) break;
        if (error.status === 401) {
          window.clearTimeout(deadline);
          return handleError(error);
        }
      }
      await new Promise((resolve) => window.setTimeout(resolve, 5000));
    }
    window.clearTimeout(deadline);
    // Stopped by the deadline (not discarded) before a final state.
    if (current() && !done) {
      row.detail = `${row.detail} ${t("Automatic updates stopped after 2 minutes; see the message trace.")}`;
      draw();
    }
  }

  async function loadDnsHealth(main) {
    const data = await api("/domains");
    const domains = (data.domains || []).map((d) => d.name);
    if (!domains.length) {
      main.appendChild(node("p", "adm-hint", t("Add an accepted domain first.")));
    } else {
      const form = node("form", "adm-form");
      form.addEventListener("submit", (event) => event.preventDefault());
      const choice = document.createElement("select");
      choice.className = "mt-select";
      for (const domain of domains) {
        const option = node("option", "", domain);
        option.value = domain;
        choice.appendChild(option);
      }
      if (domains.includes(state.dnsDomain)) choice.value = state.dnsDomain;
      field(form, "Domain", choice, "The records this domain needs, compared with what DNS returns now.");
      const results = node("div");
      // Only the latest request may fill the results (an older, slower one is dropped).
      let generation = 0;
      const show = async () => {
        const current = ++generation;
        state.dnsDomain = choice.value;
        results.replaceChildren(node("div", "adm-listempty", t("Looking up...")));
        try {
          const result = await api(`/dns-health?domain=${encodeURIComponent(choice.value)}`);
          if (current === generation) results.replaceChildren(dnsWizard(result));
        } catch (error) {
          if (current !== generation) return;
          if (error.status === 401) return handleError(error);
          results.replaceChildren(node("div", "adm-listempty", error.message));
        }
      };
      // Full admins only: the route is closed to domain admins and a viewer's POST ends its session view.
      const setupBox = node("div");
      // Another domain drops the old test results (and stops their polling).
      choice.addEventListener("change", () => {
        discardSetupTest();
        setupBox.replaceChildren();
        show();
      });
      const actions = [{ label: "Check again", icon: "Refresh", run: show }];
      if (session.role !== "viewer" && !domainSession()) actions.push({ label: "Test setup", icon: "CheckMark", run: () => setupTestDialog(choice.value, setupBox) });
      main.append(toolbar(actions), form, setupBox, results);
      show();
    }
    main.appendChild(await blocklistPanel());
  }

  // Blocklist (DNSBL) status of the server IPs, its settings and "check now".
  async function blocklistPanel() {
    const wrap = section("blocklists");
    let status;
    try {
      status = await api("/dnsbl");
    } catch (error) {
      if (error.status === 401) handleError(error);
      else wrap.appendChild(node("p", "adm-hint", error.notConfigured ? t("Blocklist monitoring needs OUTBOUND_DNS_SERVER.") : error.message));
      return wrap;
    }
    const body = node("div");
    const draw = (current) => {
      body.textContent = "";
      const report = current.report;
      if (!report) body.appendChild(node("p", "adm-hint", t(current.running ? "The first check is running." : "Not checked yet.")));
      else {
        body.appendChild(node("p", "adm-hint", t("Last check {time}; IPs from {source}.", { time: fmtTime(report.checked_at), source: report.ips[0]?.source === "configured" ? t("the settings below") : current.hostname })));
        if (report.error) body.appendChild(node("p", "adm-hint", report.error));
        const rows = report.ips.flatMap((ip) => [
          ip.ptr_error
            ? { ip: ip.ip, zone: t("reverse DNS"), state: "warning", detail: t("lookup failed") }
            : { ip: ip.ip, zone: t("reverse DNS"), state: ip.ptr.length ? (ip.fcrdns ? "ok" : "warning") : "failed", detail: ip.ptr.join(", ") || t("no PTR record") },
          ...ip.lists.map((list) => ({ ip: ip.ip, zone: list.zone, state: list.status === "listed" ? "bad" : list.status === "clean" ? "ok" : "warning", detail: t(LIST_STATE[list.status]) + (list.codes.length ? ` (${list.codes.join(", ")})` : "") })),
        ]);
        body.appendChild(
          buildTable(
            [
              { key: "ip", label: "IP address", width: "22%" },
              { key: "zone", label: "Blocklist", width: "28%" },
              { key: "state", label: "State", width: "12%", status: true },
              { key: "detail", label: "Result" },
            ],
            rows
          )
        );
      }
      const form = node("form", "adm-form");
      form.addEventListener("submit", (event) => event.preventDefault());
      const zones = field(form, "Blocklist zones", input("text", current.settings.zones.join(", ")), "Up to 10, comma-separated. Spamhaus refuses queries from public resolvers (shown as \"check not possible\").");
      const ips = field(form, "Public IP addresses", input("text", current.settings.ips.join(", ")), "Leave empty to use the A/AAAA records of the mail hostname.");
      const actions = node("div", "adm-form__actions");
      const split = (value) => value.split(",").map((item) => item.trim()).filter(Boolean);
      actions.append(
        button("Save", "mt-btn", async () => {
          try {
            draw(await api("/dnsbl", "PUT", { zones: split(zones.value), ips: split(ips.value) }));
            toast("Saved.");
          } catch (error) {
            handleError(error);
          }
        }),
        button("Check now", "mt-btn mt-btn--primary", async (event) => {
          event.target.disabled = true;
          try {
            draw(await api("/dnsbl/check", "POST"));
          } catch (error) {
            handleError(error);
            event.target.disabled = false;
          }
        })
      );
      form.appendChild(actions);
      // Viewers read only; a write would answer 401 and end their session view.
      if (session.role !== "viewer") body.appendChild(form);
    };
    draw(status);
    wrap.appendChild(body);
    return wrap;
  }

  async function twoFactorDialog() {
    let status;
    try {
      status = await api("/session/totp");
    } catch (error) {
      handleError(error);
      return;
    }
    const wrapper = node("div", "adm-form adm-form--dialog");
    const code = input("text", "");
    code.inputMode = "numeric";
    code.maxLength = 6;
    code.autocomplete = "one-time-code";
    if (status.enabled) {
      field(wrapper, "Current code", code, "Two-factor sign-in is on. Enter a code from your authenticator app to turn it off.");
      const offPassword = field(wrapper, "Password", input("password", ""), "Your admin password, to confirm the change.");
      showDialog({
        title: "Two-factor sign-in",
        body: wrapper,
        confirmLabel: "Turn off",
        onConfirm: async () => {
          try {
            await api("/session/totp", "DELETE", { code: code.value.trim(), password: offPassword.value });
            toast("Two-factor sign-in is off.");
            return true;
          } catch (error) {
            if (error.codeReused) toast(CODE_REUSED, "error");
            else if (error.status === 401) toast("The code or password was not accepted.", "error");
            else handleError(error);
            return false;
          }
        },
      });
      return;
    }
    let fresh;
    try {
      fresh = await api("/session/totp", "POST", {});
    } catch (error) {
      handleError(error);
      return;
    }
    const secret = input("text", fresh.secret);
    secret.readOnly = true;
    field(wrapper, "Secret key", secret, "Add this key to your authenticator app (time-based, 6 digits, 30 seconds), or open the link below on your phone.");
    const link = document.createElement("a");
    link.href = fresh.uri;
    link.textContent = t("otpauth link");
    wrapper.appendChild(link);
    field(wrapper, "Code from the app", code);
    const onPassword = field(wrapper, "Password", input("password", ""), "Your admin password, to confirm the change.");
    showDialog({
      title: "Turn on two-factor sign-in",
      body: wrapper,
      confirmLabel: "Turn on",
      onConfirm: async () => {
        try {
          await api("/session/totp", "POST", { secret: fresh.secret, code: code.value.trim(), password: onPassword.value });
          toast("Two-factor sign-in is on.");
          return true;
        } catch (error) {
          if (error.status === 400) toast(error.message, "error");
          else if (error.status === 401) toast("The code or password was not accepted.", "error");
          else handleError(error);
          return false;
        }
      },
    });
  }

  async function loadTokens(main) {
    const data = await api("/tokens");
    const when = (value) => (value ? new Date(value).toLocaleString() : t("never"));
    const rows = (data.tokens || []).map((token) => ({
      id: token.id,
      name: token.name,
      created: when(token.created_at),
      expires: when(token.expires_at),
      lastUsed: when(token.last_used_at),
      owner: token.owner || "-",
      scope: token.scope === "read" ? t("read-only") : t("full access"),
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          ...(canWrite()
            ? [
                {
                  label: "New",
                  icon: "Add",
                  run: () => {
              const wrapper = node("div", "adm-form adm-form--dialog");
              const name = field(wrapper, "Name", input("text", ""), "What the token is for, for example \"backup script\".");
              const days = field(wrapper, "Valid for (days)", input("number", "90"), "1 to 366 days. The token stops working when it expires or when you are disabled.");
              const scope = document.createElement("select");
              scope.className = "mt-select";
              for (const [value, label] of [["full", "full access"], ["read", "read-only"]]) {
                const option = node("option", "", t(label));
                option.value = value;
                scope.appendChild(option);
              }
              field(wrapper, "Access", scope, "A read-only token can only read (GET requests).");
              showDialog({
                title: "New API token",
                body: wrapper,
                confirmLabel: "Create",
                onConfirm: async () => {
                  try {
                    const result = await api("/tokens", "POST", { name: name.value.trim(), days: Number(days.value) || 90, scope: scope.value });
                    showConfirm("Copy the token now", `${result.token}\n\nIt will not be shown again. Send it as: Authorization: Bearer <token>`, "Done", () => true);
                    render();
                    return true;
                  } catch (error) {
                    handleError(error);
                    return false;
                  }
                },
              });
            },
          },
          {
            label: "Revoke",
            icon: "Delete",
            run: () => {
              const row = selected();
              if (!row) return toast("Select a token first.", "warning");
              showConfirm("Revoke token?", `Scripts using "${row.name}" stop working.`, "Revoke", async () => {
                try {
                  await api(`/tokens/${row.id}`, "DELETE");
                  state.selectedId = null;
                  toast("Token revoked.");
                  render();
                } catch (error) {
                  handleError(error);
                  return false;
                }
              });
            },
          },
              ]
            : []),
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "name", label: "Name", width: "34%" },
        { key: "scope", label: "Access", width: "16%" },
        { key: "lastUsed", label: "Last used", width: "25%" },
        { key: "created", label: "Created" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.name, "API token", "active");
        detailSection(pane, "token", [["Access", row.scope], ["Owner", row.owner], ["Created", row.created], ["Expires", row.expires], ["Last used", row.lastUsed]]);
      }
    );
    main.appendChild(view.element);
  }

  async function loadSecurity(main) {
    const [settings, alerts] = await Promise.all([api("/security"), api("/security/alerts").catch(() => null)]);
    main.appendChild(toolbar([{ label: "Refresh", icon: "Refresh", run: render }]));
    const save = async (body, done) => {
      try {
        await api("/security", "PUT", body);
        toast(done);
        render();
      } catch (error) {
        handleError(error);
      }
    };

    const mfa = section("two-factor sign-in");
    const mfaForm = node("div", "adm-form");
    const required = checkbox(mfaForm, "Require two-factor sign-in for admin accounts", settings.require_mfa);
    required.disabled = settings.require_mfa_forced;
    mfaForm.appendChild(node("div", "adm-field__help", t(settings.require_mfa_forced
      ? "ADMIN_REQUIRE_MFA=true in the server environment keeps this on."
      : "Accounts without an authenticator app or passkey can then only set one up after signing in. You need one on your own account to turn this on.")));
    const mfaActions = node("div", "adm-form__actions");
    mfaActions.appendChild(button("Save", "mt-btn mt-btn--primary", () => save({ require_mfa: required.checked }, "Two-factor setting saved.")));
    if (canWrite()) mfaForm.appendChild(mfaActions);
    mfa.appendChild(mfaForm);
    main.appendChild(mfa);

    const allow = section("admin IP allowlist");
    const allowForm = node("div", "adm-form");
    const list = textarea("192.0.2.0/24");
    list.value = (settings.allowlist || []).join("\n");
    field(allowForm, "Allowed addresses", list, "One address or network (CIDR) per line. Empty allows every address. The list must include your own address.");
    allowForm.appendChild(node("div", "adm-field__help", t("Your address: {ip}", { ip: settings.client_ip || t("unknown") })));
    if (settings.allowlist_disabled) allowForm.appendChild(node("div", "adm-form__notice", t("ADMIN_IP_ALLOWLIST=off in the server environment: the list is ignored.")));
    const allowActions = node("div", "adm-form__actions");
    allowActions.appendChild(button("Save", "mt-btn mt-btn--primary", () => save({ allowlist: list.value.split(/[\s,]+/).filter(Boolean) }, "Allowlist saved.")));
    if (canWrite()) allowForm.appendChild(allowActions);
    allow.appendChild(allowForm);
    main.appendChild(allow);

    const lock = section("sign-in lockout");
    const lockForm = node("div", "adm-form");
    const attempts = field(lockForm, "Failed attempts", input("number", settings.lockout.attempts), "3 to 100, counted per client address.");
    const windowSecs = field(lockForm, "Within (seconds)", input("number", settings.lockout.window_secs), "60 to 86400.");
    const banSecs = field(lockForm, "Block for (seconds)", input("number", settings.lockout.ban_secs), "60 to 604800. Applies to IMAP and ManageSieve.");
    lockForm.appendChild(node("div", "adm-field__help", t("SMTP, webmail, calendar and ActiveSync sign-ins pause for the window after the same number of failures (now {attempts} in {window} s). Admin sign-ins have their own fixed limit.", { attempts: settings.throttle.attempts, window: settings.throttle.window_secs })));
    const lockActions = node("div", "adm-form__actions");
    lockActions.appendChild(button("Save", "mt-btn mt-btn--primary", () => save({
      lockout: { attempts: Number(attempts.value), window_secs: Number(windowSecs.value), ban_secs: Number(banSecs.value) },
    }, "Lockout settings saved.")));
    if (canWrite()) lockForm.appendChild(lockActions);
    lock.appendChild(lockForm);
    main.appendChild(lock);

    const feed = section("security alerts (7 days)");
    if (!alerts) {
      feed.appendChild(node("div", "adm-listempty", t("Alerts are unavailable right now.")));
    } else {
      const kinds = {
        new_sign_in_address: "Admin sign-in from a new address",
        second_factor_removed: "Second factor removed",
        security_setting_changed: "Security setting changed",
        ban_lifted: "Blocked address released",
        credential_created: "Admin or API token created",
        sign_in_code_failed: "Admin sign-in: wrong authenticator code",
        admin_changed: "Admin account changed",
        certificate_uploaded: "TLS certificate uploaded",
      };
      const rows = alerts.alerts.map((alert) => ({
        at: new Date(alert.at).toLocaleString(),
        kind: t(kinds[alert.kind] || alert.kind),
        actor: alert.actor,
        detail: [alert.action, alert.target, alert.client_ip].filter(Boolean).join(" · "),
      }));
      for (const ban of alerts.bans) rows.unshift({ at: "-", kind: t("Address blocked after failed sign-ins"), actor: "-", detail: t("{ip} until {time}", { ip: ban.ip, time: fmtTime(ban.until) }) });
      if (alerts.many_failures) rows.unshift({ at: "-", kind: t("Many failed sign-ins"), actor: "-", detail: t("{count} failed mailbox sign-ins in the last 24 hours", { count: alerts.failed_last_day }) });
      if (!rows.length) feed.appendChild(node("div", "adm-listempty", t("No security alerts.")));
      else feed.appendChild(buildTable(
        [{ key: "at", label: "Time", width: "20%" }, { key: "kind", label: "Alert", width: "28%" }, { key: "actor", label: "Who", width: "18%" }, { key: "detail", label: "Details" }],
        rows.map((row, id) => ({ id, ...row }))
      ));
    }
    main.appendChild(feed);
  }

  async function loadAudit(main) {
    const filters = state.auditFilters || (state.auditFilters = { actor: "", action: "", from: "", to: "", q: "" });
    const pages = [];
    const form = node("div", "adm-form");
    const actor = field(form, "Who", input("text", filters.actor), "Part of the actor, for example admin:ops.");
    const action = field(form, "Action", input("text", filters.action), "Start of the action, for example token. or mailbox.");
    const from = field(form, "Since", input("date", filters.from));
    const to = field(form, "Until", input("date", filters.to));
    const q = field(form, "Text", input("text", filters.q), "Searches the target, details and client address.");
    const host = node("div");
    const more = button("Load more", "mt-btn", () => fetchPage());
    more.hidden = true;
    const query = (before) => {
      const params = new URLSearchParams();
      if (filters.actor) params.set("actor", filters.actor);
      if (filters.action) params.set("action", filters.action);
      // Dates are local days; the end day is included.
      if (filters.from) params.set("from", new Date(`${filters.from}T00:00:00`).toISOString());
      if (filters.to) {
        // Next local midnight (calendar day, so DST days stay whole).
        const end = new Date(`${filters.to}T00:00:00`);
        end.setDate(end.getDate() + 1);
        params.set("to", end.toISOString());
      }
      if (filters.q) params.set("q", filters.q);
      if (before) params.set("before", before);
      return `/audit?${params}`;
    };
    const draw = () => {
      const rows = pages.flat().map((entry) => ({
        id: entry.id,
        at: new Date(entry.at).toLocaleString(),
        actor: entry.actor,
        action: entry.action,
        target: entry.target || "-",
        ip: entry.client_ip || "-",
        detail: JSON.stringify(entry.detail || {}),
      }));
      host.replaceChildren(rows.length
        ? buildTable([{ key: "at", label: "Time", width: "18%" }, { key: "actor", label: "Who", width: "16%" }, { key: "action", label: "Action", width: "16%" }, { key: "target", label: "Target", width: "18%" }, { key: "ip", label: "Client IP", width: "12%" }, { key: "detail", label: "Details" }], rows)
        : node("div", "adm-listempty", t("No audit entries match.")));
    };
    let next = null;
    // A new search bumps the generation: older answers are dropped. One page
    // load at a time, so "Load more" cannot fetch the same page twice.
    let generation = 0;
    let loading = false;
    async function fetchPage(fresh = false) {
      if (fresh) {
        generation += 1;
        pages.length = 0;
        next = null;
      } else if (loading) {
        return;
      }
      const mine = generation;
      loading = true;
      more.disabled = true;
      try {
        const data = await api(query(next));
        if (mine !== generation) return;
        pages.push(data.entries || []);
        next = data.next;
        more.hidden = !next;
        draw();
      } catch (error) {
        if (mine === generation) handleError(error);
      } finally {
        if (mine === generation) {
          loading = false;
          more.disabled = false;
        }
      }
    }
    const actions = node("div", "adm-form__actions");
    actions.appendChild(button("Search", "mt-btn mt-btn--primary", () => {
      Object.assign(filters, { actor: actor.value.trim(), action: action.value.trim(), from: from.value, to: to.value, q: q.value.trim() });
      fetchPage(true);
    }));
    actions.appendChild(button("Clear", "mt-btn", () => {
      state.auditFilters = null;
      render();
    }));
    form.appendChild(actions);
    main.append(form, host, more);
    await fetchPage();
  }

  function roleText(role, domains) {
    if (role === "viewer") return "viewer (read-only)";
    if (role === "domain") return `domain admin: ${(domains || []).join(", ")}`;
    return "admin";
  }

  // Role select plus, for domain admins, a multi-select of the accepted domains.
  async function roleFields(wrapper, current) {
    const role = document.createElement("select");
    role.className = "mt-select";
    for (const [value, label] of [["admin", "Admin: can change everything"], ["viewer", "Viewer: read-only"], ["domain", "Domain admin: mailboxes and aliases of chosen domains"]]) {
      const option = node("option", "", t(label));
      option.value = value;
      option.selected = value === (current?.role || "admin");
      role.appendChild(option);
    }
    field(wrapper, "Role", role, "Viewers can open every page but change nothing. Domain admins see and manage only their domains.");
    const domains = document.createElement("select");
    domains.className = "mt-select";
    domains.multiple = true;
    domains.size = 6;
    let domainsError = false;
    const names = ((await api("/domains").catch(() => {
      domainsError = true;
      return { domains: [] };
    })).domains || []).map((d) => d.name);
    for (const name of new Set([...names, ...(current?.domains || [])])) {
      const option = node("option", "", name);
      option.value = name;
      option.selected = (current?.domains || []).includes(name);
      domains.appendChild(option);
    }
    const box = node("div");
    field(box, "Domains", domains, "Hold Ctrl (or Cmd) to choose several.");
    if (domainsError) box.appendChild(node("div", "adm-form__notice", t("Could not load accepted domains.")));
    wrapper.appendChild(box);
    const sync = () => (box.hidden = role.value !== "domain");
    role.addEventListener("change", sync);
    sync();
    return () => {
      const body = { role: role.value };
      if (role.value === "domain") body.domains = [...domains.selectedOptions].map((option) => option.value);
      return body;
    };
  }

  function roleDialog(row, save) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    roleFields(wrapper, row.admin).then((read) => {
      showDialog({
        title: `Change role of ${row.id}`,
        body: wrapper,
        confirmLabel: "Change",
        onConfirm: async () => {
          const body = read();
          if (body.role === "domain" && !body.domains.length) {
            toast("Choose at least one domain.", "warning");
            return false;
          }
          return save({ username: row.id, ...body }, `${row.id} is now ${roleText(body.role, body.domains)}. Open sessions end.`);
        },
      });
    }, handleError);
  }

  async function loadAdmins(main) {
    const data = await api("/admins");
    const rows = (data.admins || []).map((admin) => ({
      id: admin.username,
      name: admin.username,
      role: roleText(admin.role, admin.domains),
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
          ...(canWrite()
            ? [
                { label: "New", icon: "Add", run: () => adminDialog(null, save) },
                { label: "Reset password", icon: "Permissions", run: need((row) => adminDialog(row, save)) },
                {
                  label: "Change role",
                  icon: "Org",
                  run: need((row) => roleDialog(row, save)),
                },
                { label: "Notice address", icon: "Mail", run: need((row) => notifyDialog(row, save)) },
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
              ]
            : []),
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "name", label: "Username", width: "25%" },
        { key: "role", label: "Role", width: "18%" },
        { key: "state", label: "State", width: "14%", status: true },
        { key: "created", label: "Created", width: "22%" },
        { key: "lastLogin", label: "Last sign-in" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.name, "admin account", row.state);
        detailSection(pane, "account", [
          ["Role", row.role],
          ["Domains", (row.admin.domains || []).join(", ") || "all"],
          ["Notice address", row.admin.notify_email || "none"],
          ["Created", row.created],
          ["Last sign-in", row.lastLogin],
        ]);
      }
    );
    main.appendChild(view.element);
  }

  function notifyDialog(row, save) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const address = field(wrapper, "Notice address", input("email", row.admin.notify_email || ""), "Certificate expiry notices and critical alerts go to every admin's notice address, even with alerting off. Empty removes it.");
    showDialog({
      title: `Notice address for ${row.id}`,
      body: wrapper,
      confirmLabel: "Save",
      onConfirm: () => save({ username: row.id, notify_email: address.value.trim() }, address.value.trim() ? "Notice address saved." : "Notice address removed."),
    });
  }

  async function adminDialog(row, save) {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const username = field(wrapper, "Username", input("text", row ? row.id : ""), "Lowercase letters, digits, dot, dash and underscore. Not an email address.");
    username.readOnly = Boolean(row);
    const password = field(wrapper, row ? "New password" : "Password", input("password", ""), "At least 12 characters.");
    password.autocomplete = "new-password";
    let readRole = null;
    if (!row) {
      try {
        readRole = await roleFields(wrapper, null);
      } catch (error) {
        handleError(error);
        return;
      }
    }
    showDialog({
      title: row ? `Reset password for ${row.id}` : "New admin account",
      body: wrapper,
      confirmLabel: "Save",
      onConfirm: async () => {
        if (!username.value.trim() || !password.value) {
          toast("Enter a username and password.", "warning");
          return false;
        }
        const body = { username: username.value.trim(), password: password.value };
        if (!row && readRole) Object.assign(body, readRole());
        if (body.role === "domain" && !body.domains.length) {
          toast("Choose at least one domain.", "warning");
          return false;
        }
        const ok = await save(body, row ? "Password changed." : "Admin created.");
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
          expires: box.expires_at ? fmtTime(box.expires_at) : "-",
          state: box.disabled ? "disabled" : box.expired ? "expired" : "active",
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
          ...(canWrite()
            ? [
                { label: "New", icon: "Add", run: () => groupDialog() },
                { label: "Edit", icon: "Edit", run: () => (selected() ? groupDialog(selected()) : toast("Select an alias or group first.", "warning")) },
                { label: "Delete", icon: "Delete", run: remove },
              ]
            : []),
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "name", label: "Display name", width: "18%" },
        { key: "address", label: "Email address", width: "28%" },
        { key: "type", label: "Type", width: "16%" },
        { key: "members", label: "Members", width: "10%" },
        { key: "expires", label: "Expires", width: "18%" },
        { key: "state", label: "State", status: true },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.name, row.address, row.state);
        detailSection(pane, row.type, row.list.map((member, index) => [index === 0 ? "Delivers to" : "", member]));
        if (row.box.expires_at) detailSection(pane, "expiry", [["Expires", row.expires]]);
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
    // The last day it delivers (local time); empty keeps it forever.
    const day = (unix) => {
      const date = new Date(unix * 1000);
      return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
    };
    const expires = field(wrapper, "Expires after", input("date", box.expires_at ? day(box.expires_at) : ""), "Optional. After this day the address rejects mail like an unknown address.");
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
            ...(expires.value
              ? { expires_at: Math.floor(new Date(`${expires.value}T23:59:59`).getTime() / 1000) }
              : box.expires_at
                ? { expires_at: 0 }
                : {}),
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

  function importDialog() {
    const wrapper = node("div", "adm-form adm-form--dialog");
    const text = document.createElement("textarea");
    text.className = "mt-textarea";
    text.rows = 10;
    text.placeholder = "address,name,password,forward\nanna@example.com,Anna Berger,a long password here,\n";
    field(wrapper, "Mailboxes (CSV)", text, "One mailbox per line: address, display name, password (12+ characters, empty keeps the current one), optional forward addresses separated by ;. Existing mailboxes are updated.");
    const file = document.createElement("input");
    file.type = "file";
    file.disabled = !canWrite();
    file.accept = ".csv,text/csv,text/plain";
    file.addEventListener("change", async () => {
      if (file.files[0]) text.value = await file.files[0].text();
    });
    field(wrapper, "Or choose a file", file);
    showDialog({
      title: "Import mailboxes",
      body: wrapper,
      confirmLabel: "Import",
      onConfirm: async () => {
        try {
          const data = await apiRaw("/mailboxes/import", "POST", text.value, "text/csv");
          const failed = data.results.filter((r) => !r.ok);
          toast(`${data.results.length - failed.length} imported, ${failed.length} failed.`, failed.length ? "warning" : undefined);
          if (failed.length) {
            showConfirm("Some lines were not imported", failed.slice(0, 8).map((r) => `line ${r.line}: ${r.address || ""} ${r.error}`).join("\n"), "OK", () => true);
          }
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
    // Domain admins cannot hand out this flag; the server refuses it from them.
    const domainAdmin = domainSession() ? null : checkbox(wrapper, "Domain administrator", Boolean(box.domain_admin));
    const disabled = checkbox(wrapper, "Disabled (no sign-in, no mail)", Boolean(box.disabled));
    const resource = document.createElement("select");
    resource.className = "mt-select";
    for (const [value, label] of [["", "Normal mailbox"], ["room", "Room"], ["equipment", "Equipment"]]) {
      const option = node("option", "", t(label));
      option.value = value;
      resource.appendChild(option);
    }
    resource.value = box.resource || "";
    field(wrapper, "Resource", resource, "A room or equipment books itself: invitations from users of its domain are accepted when the slot is free and declined when it is taken. A new resource gets a random password nobody knows, so it cannot sign in.");
    const capacity = field(wrapper, "Capacity", input("number", box.capacity || ""), "Optional, for rooms: how many people fit.");
    capacity.min = "0";
    capacity.max = "100000";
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
        };
        if (domainAdmin) body.domain_admin = domainAdmin.checked;
        if (password.value) body.password = password.value;
        body.resource = resource.value;
        body.capacity = resource.value ? Number(capacity.value) || 0 : 0;
        // Nobody signs in as a new resource: a random password nobody sees.
        if (!row && resource.value && !password.value) {
          const bytes = crypto.getRandomValues(new Uint8Array(32));
          body.password = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
        }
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
    for (const value of ["2048", "4096"]) {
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
        ...(canWrite() ? [{ label: "Add mailbox quota", icon: "Add", primary: true, run: () => quotaDialog("user") }] : []),
        ...(canWrite() && !domainSession()
          ? [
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
            ]
          : []),
      ])
    );
    if (data.state) main.appendChild(buildMetrics([["Total usage", fmtBytes(usage.total_bytes)], ["Warning threshold", `${data.warn_percent} %`]]));
    else main.appendChild(node("div", "adm-form__notice", t("No usage has been calculated yet. Use \"Recalculate usage\" to scan the mail store.")));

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
          if (canWrite()) pane.appendChild(actions("user", row));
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
          if (canWrite() && !domainSession()) pane.appendChild(actions("domain", row));
        }
      ).element
    );
    main.appendChild(domainSection);

    const form = node("form", "adm-form");
    const notify = domainSession() ? null : await api("/quota/notify").catch(() => null);
    if (notify) {
      const notifySection = node("div", "adm-form__section");
      notifySection.appendChild(node("h3", "", t("notice mails")));
      const box = checkbox(notifySection, "Mail users when their mailbox reaches 80 % and 95 % of its quota", notify.enabled);
      box.disabled = !canWrite();
      let confirmed = Boolean(notify.enabled);
      box.addEventListener("change", async () => {
        // Disabled while saving: one request at a time.
        box.disabled = true;
        try {
          const saved = await api("/quota/notify", "PUT", { enabled: box.checked });
          confirmed = Boolean(saved.enabled);
          toast(confirmed ? "Quota notices on." : "Quota notices off.");
        } catch (error) {
          handleError(error);
        } finally {
          box.checked = confirmed;
          box.disabled = false;
        }
      });
      notifySection.appendChild(node("div", "adm-field__help", t("One mail per crossing, not repeated while the mailbox stays above it. Uses the usage of the last recalculation.")));
      form.appendChild(notifySection);
    }
    if (canWrite() && !domainSession()) {
      const warnSection = node("div", "adm-form__section");
      warnSection.appendChild(node("h3", "", t("warning threshold")));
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
    }
    form.addEventListener("submit", (event) => event.preventDefault());
    if (form.children.length) main.appendChild(form);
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

  function systemPanel(system) {
    const db = system.database || {};
    const sys = section("system");
    sys.appendChild(
      buildTable(
        [{ key: "item", label: "Item", width: "30%" }, { key: "value", label: "Value" }],
        [
          { item: "rmail version", value: system.version },
          { item: "Database", value: db.reachable ? db.version : "not reachable" },
          { item: "Database size", value: db.reachable ? `${(db.size_bytes / 1048576).toFixed(1)} MB` : "-" },
          { item: "Schema version", value: db.reachable ? db.schema_version : "-" },
          { item: "Database connections", value: db.reachable ? db.connections : "-" },
        ]
      )
    );
    return sys;
  }

  async function loadUrlPolicy(main) {
    const data = await api("/url-policy");
    const form = node("div", "adm-form");
    const list = document.createElement("textarea");
    list.className = "mt-textarea";
    list.rows = 10;
    list.value = (data.domains || []).join("\n");
    field(form, "Blocked domains", list, "One per line, for example phish.example. Subdomains are included. Up to 1000.");
    const action = document.createElement("select");
    action.className = "mt-select";
    for (const [value, label] of [["junk", "Deliver to the Junk folder"], ["reject", "Refuse the message (554)"]]) {
      const option = document.createElement("option");
      option.value = value;
      option.textContent = t(label);
      option.selected = data.action === value;
      action.appendChild(option);
    }
    field(form, "Action", action);
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Save", "mt-btn mt-btn--primary", async () => {
        try {
          const saved = await api("/url-policy", "PUT", { domains: list.value.split(/\s+/).filter(Boolean), action: action.value });
          list.value = saved.domains.join("\n");
          toast("URL block list saved.");
        } catch (error) {
          if (error.status === 400) toast(error.message, "error");
          else handleError(error);
        }
      })
    );
    if (canWrite()) form.appendChild(actions);
    main.appendChild(form);
  }

  async function loadDmarc(main) {
    const host = node("div");
    const file = document.createElement("input");
    file.type = "file";
    file.disabled = !canWrite();
    file.accept = ".xml,.gz,application/xml,application/gzip";
    file.setAttribute("aria-label", t("DMARC report file"));
    file.addEventListener("change", async () => {
      const chosen = file.files[0];
      if (!chosen) return;
      try {
        let body = chosen;
        if (/\.gz$/i.test(chosen.name)) {
          if (typeof DecompressionStream !== "function") {
            toast("This browser cannot unpack .gz reports; upload the .xml file instead.", "warning");
            return;
          }
          const MAX_DMARC_BYTES = 16 * 1024 * 1024;
          const reader = chosen.stream().pipeThrough(new DecompressionStream("gzip")).getReader();
          const chunks = [];
          let total = 0;
          for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            total += value.byteLength;
            if (total > MAX_DMARC_BYTES) {
              await reader.cancel();
              toast("Decompressed DMARC report exceeds 16 MB.", "warning");
              return;
            }
            chunks.push(value);
          }
          body = new Blob(chunks, { type: "application/xml" });
        } else if (/\.zip$/i.test(chosen.name)) {
          toast("Unpack .zip reports first; .xml and .gz open directly.", "warning");
          return;
        }
        const data = await apiRaw("/dmarc/report", "POST", body, "application/xml");
        host.textContent = "";
        const day = (secs) => new Date(secs * 1000).toISOString().slice(0, 10);
        const head = section("report");
        head.appendChild(
          buildTable(
            [{ key: "item", label: "Item", width: "30%" }, { key: "value", label: "Value" }],
            [
              { item: "From", value: data.org_name },
              { item: "Report ID", value: data.report_id },
              { item: "Period", value: `${day(data.begin)} to ${day(data.end)}` },
              { item: "Domain / policy", value: `${data.domain} (p=${data.policy})` },
            ]
          )
        );
        host.appendChild(head);
        const rows = section("sending servers");
        rows.appendChild(
          buildTable(
            [
              { key: "source_ip", label: "Source IP", width: "22%" },
              { key: "count", label: "Messages", width: "12%" },
              { key: "header_from", label: "From domain", width: "24%" },
              { key: "dkim", label: "DKIM", width: "12%" },
              { key: "spf", label: "SPF", width: "12%" },
              { key: "disposition", label: "Applied" },
            ],
            data.rows || []
          )
        );
        host.appendChild(rows);
      } catch (error) {
        if (error.status === 400) toast(error.message, "error");
        else handleError(error);
      }
    });
    const form = node("div", "adm-form");
    field(form, "Report file", file, "Reports arrive by mail at the rua address of your DMARC record, usually as .gz or .zip attachments.");
    main.append(form, host);
  }

  async function loadDevices(main) {
    const data = await api("/mobile/devices");
    const rows = (data.devices || []).map((d) => ({
      id: `${d.address}/${d.device}`,
      address: d.address,
      device: d.device,
      type: d.device_type || "-",
      lastSeen: d.last_seen,
      state: d.blocked ? "blocked" : "allowed",
      d,
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const need = (run) => () => (selected() ? run(selected()) : toast("Select a device first.", "warning"));
    const block = async (row, blocked) => {
      try {
        await api("/mobile/devices/block", "POST", { address: row.address, device: row.device, blocked });
        toast(blocked ? "Device blocked." : "Device allowed.");
        render();
      } catch (error) {
        handleError(error);
      }
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          ...(canWrite()
            ? [
                { label: "Block", icon: "Blocked", run: need((row) => block(row, true)) },
                { label: "Allow", icon: "CheckMark", run: need((row) => block(row, false)) },
                {
                  label: "Remove partnership",
                  icon: "Delete",
                  run: need((row) =>
                    showConfirm("Remove partnership?", `${row.device} of ${row.address} syncs all mail again from the start. A blocked device is allowed again.`, "Remove", async () => {
                      try {
                        await api(`/mobile/devices?address=${encodeURIComponent(row.address)}&device=${encodeURIComponent(row.device)}`, "DELETE");
                        state.selectedId = null;
                        toast("Partnership removed.");
                        render();
                      } catch (error) {
                        handleError(error);
                        return false;
                      }
                    })
                  ),
                },
                {
                  label: "Remote wipe",
                  icon: "Warning",
                  run: need((row) =>
                    showConfirm("Wipe this device?", `At its next sync, ${row.device} of ${row.address} is told to erase itself (for a lost phone; some apps only remove the account). It is blocked afterwards.`, "Wipe", async () => {
                      try {
                        await api("/mobile/devices/wipe", "POST", { address: row.address, device: row.device });
                        toast("Wipe requested; it runs at the next sync.");
                        render();
                      } catch (error) {
                        handleError(error);
                        return false;
                      }
                    })
                  ),
                },
              ]
            : []),
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "address", label: "Mailbox", width: "30%" },
        { key: "type", label: "Device type", width: "18%" },
        { key: "lastSeen", label: "Last sync", width: "24%" },
        { key: "state", label: "Access", status: true },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.type, row.address, row.state);
        detailSection(pane, "device", [
          ["Device ID", row.device],
          ["User agent", row.d.user_agent || "-"],
          ["First sync", row.d.first_seen],
          ["Last sync", row.lastSeen],
          ["Remote wipe", row.d.wipe_pending ? "pending" : "-"],
        ]);
      }
    );
    main.appendChild(view.element);
    // Device policy for all ActiveSync devices.
    const policy = await api("/mobile/policy").catch(() => null);
    if (!policy) return;
    const panel = section("device policy");
    const form = node("div", "adm-form");
    const require = checkbox(form, "Require a device password (PIN) to sync", policy.require_password);
    const length = field(form, "Minimum password length", input("number", String(policy.min_password_length || 4)), "1 to 16. Devices accept the policy at their next sync.");
    const actions = node("div", "adm-form__actions");
    actions.appendChild(
      button("Save", "mt-btn mt-btn--primary", async () => {
        try {
          await api("/mobile/policy", "PUT", { require_password: require.checked, min_password_length: Number(length.value) || 4 });
          toast("Device policy saved.");
        } catch (error) {
          if (error.status === 400) toast(error.message, "error");
          else handleError(error);
        }
      })
    );
    if (canWrite()) form.appendChild(actions);
    panel.appendChild(form);
    main.appendChild(panel);
  }

  async function loadLogs(main) {
    const search = input("search", state.logQuery || "");
    search.placeholder = t("Filter, e.g. failure, queue, imap");
    search.setAttribute("aria-label", t("Filter log lines"));
    const box = node("pre", "adm-log");
    const show = async () => {
      state.logQuery = search.value;
      try {
        const data = await api(`/logs?limit=1000&q=${encodeURIComponent(search.value)}`);
        const lines = (data.lines || []).map((l) => `${new Date(l.at * 1000).toLocaleString()}  ${l.line}`);
        box.textContent = lines.length ? lines.join("\n") : "No matching lines.";
      } catch (error) {
        handleError(error);
      }
    };
    search.addEventListener("keydown", (event) => {
      if (event.key === "Enter") show();
    });
    main.appendChild(toolbar([{ label: "Refresh", icon: "Refresh", run: show }]));
    const form = node("div", "adm-form");
    field(form, "Filter", search, "Newest first; the last 5000 lines since the server started.");
    main.append(form, box);
    await show();
  }

  async function loadBackups(main) {
    const data = await api("/backups");
    main.appendChild(
      toolbar([
        { label: "Refresh", icon: "Refresh", run: render },
        ...(canWrite()
          ? [
              {
                label: "Back up now",
                icon: "Upload",
                run: async () => {
                  try {
                    await api("/backups", "POST");
                    toast("Backup started. Refresh to see when it is done.");
                    render();
                  } catch (error) {
                    if (error.status === 409) toast(error.message, "warning");
                    else handleError(error);
                  }
                },
              },
            ]
          : []),
      ])
    );
    const verify = data.verify;
    const verified = !verify
      ? "-"
      : verify.ok
        ? t("ok: {backup}, {objects} objects, {time}", { backup: verify.backup, objects: verify.objects, time: fmtTime(verify.at) })
        : t("FAILED: {backup}, {detail}, {time}", {
            backup: verify.backup,
            detail: verify.error || t("{failed} bad objects", { failed: verify.failed }),
            time: fmtTime(verify.at),
          });
    const restored = data.last_restore?.error
      ? `${data.last_restore.mailbox}: ${data.last_restore.error}, ${fmtTime(data.last_restore.at)}`
      : data.last_restore
      ? t("{mailbox}: {restored} restored, {skipped} still there, {failed} failed, {time}", {
          ...data.last_restore,
          mailbox: data.last_restore.mailbox + (data.last_restore.folder ? `/${data.last_restore.folder}` : ""),
          time: fmtTime(data.last_restore.at),
        })
      : "-";
    const info = section("status");
    info.appendChild(
      buildTable(
        [{ key: "item", label: "Item", width: "30%" }, { key: "value", label: "Value" }],
        [
          { item: "State", value: data.running ? "backup job running" : "idle" },
          { item: "Last error", value: data.last_error || "-" },
          { item: "Included", value: (data.includes || []).join(", ") || "-" },
          { item: "Last verification", value: verified },
          { item: "Object store", value: data.store ? t("{objects} objects, {size}", { objects: data.store.objects, size: fmtBytes(data.store.bytes) }) : "-" },
          { item: "Last restore", value: restored },
        ]
      )
    );
    main.appendChild(info);
    const list = section("backups");
    const rows = (data.backups || []).map((b) => ({ id: b.name, name: b.name, format: String(b.format), size: fmtBytes(b.bytes) }));
    const browse = node("div");
    const select = (row) => {
      state.selectedId = row.id;
      list.querySelector("table")?.replaceWith(table());
      browseBackup(browse, row.name);
    };
    const table = () =>
      buildTable([{ key: "name", label: "Name", width: "50%" }, { key: "format", label: "Format", width: "15%" }, { key: "size", label: "Size" }], rows, select);
    list.appendChild(table());
    if (!rows.length) list.appendChild(node("div", "adm-listempty", t("No backups yet.")));
    else list.appendChild(node("div", "adm-field__help", t("Select a backup to verify it or to restore mailboxes, folders or messages from it.")));
    main.append(list, browse);
    const chosen = rows.find((row) => row.id === state.selectedId);
    if (chosen) browseBackup(browse, chosen.name);
  }

  // Restore from one backup into the live folders; messages still there are skipped.
  let backupSeq = 0;
  async function browseBackup(host, name) {
    const seq = ++backupSeq;
    host.textContent = "";
    const base = `/backups/${encodeURIComponent(name)}`;
    const wrap = section("restore");
    host.appendChild(wrap);
    const job = async (path, body, message) => {
      try {
        await api(base + path, "POST", body);
        toast(message);
      } catch (error) {
        if (error.status === 409) toast(error.message, "warning");
        else handleError(error);
      }
    };
    if (canWrite()) {
      wrap.appendChild(
        toolbar([{ label: "Verify this backup", icon: "Health", run: () => job("/verify", undefined, "Verification started. Refresh to see the result.") }])
      );
    }
    let mailboxes;
    try {
      mailboxes = (await api(`${base}/mailboxes`)).mailboxes || [];
    } catch (error) {
      if (seq === backupSeq) handleError(error);
      return;
    }
    if (seq !== backupSeq) return;
    if (!mailboxes.length) {
      wrap.appendChild(node("div", "adm-listempty", t("This backup holds no mailboxes.")));
      return;
    }
    const form = node("div", "adm-form");
    const mailboxPick = field(form, "Mailbox", choice(mailboxes.map((m) => [m.mailbox, `${m.label} (${m.messages})`])));
    const folderPick = field(form, "Folder", choice([]));
    const query = field(form, "Search headers", input("search", ""), "From, To or Subject; newest messages first.");
    wrap.appendChild(form);
    const actions = node("div");
    const listHost = node("div");
    wrap.append(actions, listHost);
    const restoreJob = (body, what) =>
      showDialog({
        title: "Restore from backup?",
        body: t("{what} from {backup} go back into their original folders. Messages that are still there are skipped.", { what, backup: name }),
        confirmLabel: "Restore",
        onConfirm: () => job("/restore", body, "Restore started. Refresh to see the result."),
      });
    let checks = new Set();
    let cursor = 0;
    let rows = [];
    const showPage = async (more) => {
      if (!more) {
        cursor = 0;
        rows = [];
        checks = new Set();
      }
      const params = queryString({ mailbox: mailboxPick.value, folder: folderPick.value, q: query.value.trim(), cursor: String(cursor) });
      let page;
      try {
        page = await api(`${base}/messages${params}${params ? "&" : "?"}limit=50`);
      } catch (error) {
        if (seq === backupSeq) handleError(error);
        return;
      }
      if (seq !== backupSeq) return;
      rows = rows.concat((page.messages || []).map((m) => ({ id: m.name, date: m.date, from: m.from, subject: m.subject, size: fmtBytes(m.bytes) })));
      cursor = page.next;
      listHost.textContent = "";
      listHost.appendChild(
        buildTable(
          [{ key: "date", label: "Date", width: "22%" }, { key: "from", label: "From", width: "28%" }, { key: "subject", label: "Subject" }, { key: "size", label: "Size", width: "10%" }],
          rows,
          null,
          checks
        )
      );
      if (!rows.length) listHost.appendChild(node("div", "adm-listempty", t("No messages match.")));
      listHost.appendChild(node("div", "adm-liststatus", t("Showing {visible} of {total} messages", { visible: rows.length, total: page.total })));
      if (page.next !== null && page.next !== undefined) listHost.appendChild(button("Show more", "mt-btn", () => showPage(true)));
    };
    const showFolders = async () => {
      let folders;
      try {
        folders = (await api(`${base}/folders${queryString({ mailbox: mailboxPick.value })}`)).folders || [];
      } catch (error) {
        if (seq === backupSeq) handleError(error);
        return;
      }
      if (seq !== backupSeq) return;
      folderPick.textContent = "";
      for (const f of folders) {
        const option = node("option", "", `${f.name} (${f.messages})`);
        option.value = f.folder;
        folderPick.appendChild(option);
      }
      await showPage(false);
    };
    actions.appendChild(
      toolbar([
        { label: "Search", icon: "Search", run: () => showPage(false) },
        ...(canWrite()
          ? [
              {
                label: "Restore selected",
                icon: "Download",
                run: () => {
                  if (!checks.size) return toast("Select messages first.", "warning");
                  restoreJob({ mailbox: mailboxPick.value, folder: folderPick.value, messages: [...checks] }, t("{count} messages", { count: checks.size }));
                },
              },
              { label: "Restore folder", icon: "Download", run: () => restoreJob({ mailbox: mailboxPick.value, folder: folderPick.value }, t("All messages of this folder")) },
              { label: "Restore mailbox", icon: "Download", run: () => restoreJob({ mailbox: mailboxPick.value }, t("All messages of this mailbox")) },
            ]
          : []),
      ])
    );
    mailboxPick.addEventListener("change", showFolders);
    folderPick.addEventListener("change", () => showPage(false));
    query.addEventListener("keydown", (event) => {
      if (event.key === "Enter") showPage(false);
    });
    await showFolders();
  }

  async function loadDatabases(main) {
    const system = await api("/system");
    main.appendChild(toolbar([{ label: "Refresh", icon: "Refresh", run: render }]));
    main.appendChild(systemPanel(system));
  }

  async function loadRemoteDomains(main) {
    const data = await api("/remote-domains");
    const domains = data.domains || [];
    const rows = domains.map((d, index) => ({
      id: index,
      domain: d.domain === "*" ? "* (all other domains)" : d.domain,
      reply: d.auto_reply ? "allowed" : "blocked",
      forward: d.auto_forward ? "allowed" : "blocked",
      d,
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const save = async (list, done) => {
      try {
        await api("/remote-domains", "PUT", { domains: list });
        toast(done);
        render();
        return true;
      } catch (error) {
        if (error.status === 400) toast(error.message, "error");
        else handleError(error);
        return false;
      }
    };
    const edit = (row) => {
      const current = row ? row.d : { domain: domains.some((d) => d.domain === "*") ? "" : "*", auto_reply: true, auto_forward: false };
      const wrapper = node("div", "adm-form adm-form--dialog");
      const domain = field(wrapper, "Domain", input("text", current.domain), "* for all other domains; a domain also covers its subdomains.");
      const reply = checkbox(wrapper, "Allow automatic replies", current.auto_reply);
      const forward = checkbox(wrapper, "Allow automatic forwarding", current.auto_forward);
      showDialog({
        title: row ? "Edit remote domain" : "New remote domain",
        body: wrapper,
        confirmLabel: "Save",
        onConfirm: () => {
          const next = { domain: domain.value.trim(), auto_reply: reply.checked, auto_forward: forward.checked };
          const list = domains.slice();
          if (row) list[row.id] = next;
          else list.push(next);
          return save(list, "Remote domain saved.");
        },
      });
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          ...(canWrite()
            ? [
                { label: "New", icon: "Add", run: () => edit(null) },
                { label: "Edit", icon: "Edit", run: () => (selected() ? edit(selected()) : toast("Select a domain first.", "warning")) },
                {
                  label: "Delete",
                  icon: "Delete",
                  run: () => {
                    const row = selected();
                    if (!row) return toast("Select a domain first.", "warning");
                    showConfirm("Delete remote domain?", `${row.domain} falls back to the * entry.`, "Delete", () => {
                      state.selectedId = null;
                      return save(domains.filter((_, index) => index !== row.id), "Remote domain deleted.");
                    });
                  },
                },
              ]
            : []),
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "domain", label: "Domain", width: "40%" },
        { key: "reply", label: "Automatic replies", width: "25%" },
        { key: "forward", label: "Automatic forwarding" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.domain, "remote domain", "");
        detailSection(pane, "settings", [["Automatic replies", row.reply], ["Automatic forwarding", row.forward]]);
      }
    );
    main.appendChild(view.element);
  }

  async function loadSharing(main) {
    const data = await api("/sharing");
    const rows = (data.shares || []).map((share, index) => ({
      id: index,
      owner: share.owner,
      what: `${share.kind === "calendar" ? "calendar" : "address book"} "${share.collection}"`,
      address: share.address,
      access: share.write ? "can edit" : "can view",
      share,
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const send = async (method, body, done) => {
      try {
        await api("/sharing", method, body);
        toast(done);
        render();
        return true;
      } catch (error) {
        if (error.status === 400 || error.status === 404) toast(error.message, "error");
        else handleError(error);
        return false;
      }
    };
    const edit = (row) => {
      const current = row ? row.share : { owner: "", kind: "calendar", collection: "default", address: "", write: false };
      const wrapper = node("div", "adm-form adm-form--dialog");
      const owner = field(wrapper, "Owner mailbox", input("email", current.owner), "The mailbox whose calendar or address book is shared.");
      const kind = document.createElement("select");
      kind.className = "mt-select";
      for (const [value, label] of [["calendar", "Calendar"], ["contacts", "Address book"]]) {
        const option = node("option", "", t(label));
        option.value = value;
        option.selected = value === current.kind;
        kind.appendChild(option);
      }
      field(wrapper, "Type", kind);
      const collection = field(wrapper, "Name", input("text", current.collection), "default is the mailbox's main calendar or address book.");
      const address = field(wrapper, "Shared with", input("email", current.address));
      const write = checkbox(wrapper, "Can edit (not only view)", current.write);
      if (row) for (const control of [owner, kind, collection, address]) control.disabled = true;
      showDialog({
        title: row ? "Change access" : "New share",
        body: wrapper,
        confirmLabel: "Save",
        onConfirm: () =>
          send("PUT", {
            owner: owner.value.trim(),
            kind: kind.value,
            collection: collection.value.trim(),
            address: address.value.trim(),
            write: write.checked,
          }, "Share saved."),
      });
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          ...(canWrite()
            ? [
                { label: "New", icon: "Add", run: () => edit(null) },
                { label: "Edit", icon: "Edit", run: () => (selected() ? edit(selected()) : toast("Select a share first.", "warning")) },
                {
                  label: "Remove",
                  icon: "Delete",
                  run: () => {
                    const row = selected();
                    if (!row) return toast("Select a share first.", "warning");
                    showConfirm("Remove share?", `${row.address} loses access to ${row.owner}'s ${row.what}.`, "Remove", () => {
                      state.selectedId = null;
                      return send("DELETE", row.share, "Share removed.");
                    });
                  },
                },
              ]
            : []),
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "owner", label: "Owner", width: "30%" },
        { key: "what", label: "Shared item", width: "25%" },
        { key: "address", label: "Shared with", width: "30%" },
        { key: "access", label: "Access" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.what, row.owner, "");
        detailSection(pane, "access", [["Shared with", row.address], ["Access", row.access]]);
      }
    );
    main.appendChild(view.element);
  }

  async function loadMigration(main) {
    const data = await api("/migration");
    const when = (secs) => (secs ? new Date(secs * 1000).toLocaleString() : "-");
    const rows = (data.jobs || []).map((job) => ({
      id: job.id,
      mailbox: job.mailbox,
      remote: `${job.username} @ ${job.host}:${job.port}`,
      state: job.state === "failed" ? `failed: ${job.error || ""}` : job.state,
      copied: `${job.copied} messages, ${job.folders} folders`,
      job,
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    const call = async (path, method, body, done) => {
      try {
        await api(path, method, body);
        toast(done);
        render();
        return true;
      } catch (error) {
        if ([400, 404, 409].includes(error.status)) toast(error.message, "error");
        else handleError(error);
        return false;
      }
    };
    const create = () => {
      const wrapper = node("div", "adm-form adm-form--dialog");
      const mailbox = field(wrapper, "Local mailbox", input("email", ""), "The mail is copied into this existing mailbox.");
      const host = field(wrapper, "Remote IMAP server", input("text", ""), "Host name of the old server, e.g. imap.example.com.");
      const security = document.createElement("select");
      security.className = "mt-select";
      for (const [value, label] of [["tls", "TLS (port 993)"], ["starttls", "STARTTLS (port 143)"], ["none", "None (port 143, unencrypted)"]]) {
        const option = node("option", "", t(label));
        option.value = value;
        security.appendChild(option);
      }
      field(wrapper, "Encryption", security);
      const port = field(wrapper, "Port", input("number", ""), "Leave empty for the usual port.");
      const username = field(wrapper, "Remote user name", input("text", ""));
      const password = field(wrapper, "Remote password", input("password", ""), "Kept only until the copy finishes.");
      const insecure = checkbox(wrapper, "Accept any certificate (old servers with self-signed certificates)", false);
      showDialog({
        title: "New migration",
        body: wrapper,
        confirmLabel: "Start",
        onConfirm: () =>
          call("/migration", "POST", {
            mailbox: mailbox.value.trim(),
            host: host.value.trim(),
            port: port.value ? Number(port.value) : null,
            security: security.value,
            username: username.value,
            password: password.value,
            insecure: insecure.checked,
          }, "Migration queued."),
      });
    };
    const rerun = (row) => {
      if (row.job.has_password) return call(`/migration/${encodeURIComponent(row.id)}/run`, "POST", {}, "Migration queued again.");
      const wrapper = node("div", "adm-form adm-form--dialog");
      const password = field(wrapper, "Remote password", input("password", ""), "Only new mail since the last run is copied.");
      showDialog({
        title: "Run again",
        body: wrapper,
        confirmLabel: "Start",
        onConfirm: () => call(`/migration/${encodeURIComponent(row.id)}/run`, "POST", { password: password.value }, "Migration queued again."),
      });
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          ...(canWrite()
            ? [
                { label: "New", icon: "Add", run: create },
                { label: "Run again", icon: "Sync", run: () => (selected() ? rerun(selected()) : toast("Select a job first.", "warning")) },
                {
                  label: "Delete",
                  icon: "Delete",
                  run: () => {
                    const row = selected();
                    if (!row) return toast("Select a job first.", "warning");
                    showConfirm("Delete migration job?", `The copied mail stays in ${row.mailbox}.`, "Delete", () => {
                      state.selectedId = null;
                      return call(`/migration/${encodeURIComponent(row.id)}`, "DELETE", null, "Migration job deleted.");
                    });
                  },
                },
              ]
            : []),
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "mailbox", label: "Local mailbox", width: "25%" },
        { key: "remote", label: "Remote account", width: "30%" },
        { key: "state", label: "State", width: "20%" },
        { key: "copied", label: "Copied" },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.mailbox, "migration", "");
        detailSection(pane, "job", [
          ["Remote", row.remote],
          ["Encryption", `${row.job.security}${row.job.insecure ? " (any certificate)" : ""}`],
          ["State", row.state],
          ["Copied", row.copied],
          ["Created", when(row.job.created_at)],
          ["Finished", when(row.job.finished_at)],
        ]);
      }
    );
    main.appendChild(view.element);
  }

  async function loadRelays(main) {
    const data = await api("/relays");
    const routes = data.routes || [];
    const rows = routes.map((route, index) => ({
      id: index,
      domain: route.domain || "(all other domains)",
      host: `${route.host}:${route.port}`,
      auth: route.username ? `${route.username}${route.has_password ? "" : " (no password)"}` : "-",
      state: route.disabled ? "disabled" : "active",
      route,
    }));
    const selected = () => rows.find((row) => String(row.id) === String(state.selectedId));
    // The API takes the whole list; passwords left out stay as stored.
    const saveAll = async (list, done) => {
      try {
        await api("/relays", "PUT", { routes: list.map(({ has_password, ...route }) => route) });
        toast(done);
        render();
        return true;
      } catch (error) {
        if (error.status === 400) toast(error.message, "error");
        else handleError(error);
        return false;
      }
    };
    const edit = (row) => {
      const route = row ? row.route : { domain: "", host: "", port: 587, username: "", disabled: false };
      const wrapper = node("div", "adm-form adm-form--dialog");
      const domain = field(wrapper, "Recipient domain", input("text", route.domain), "Mail to this domain goes through the relay. Leave empty for all other domains. Without an empty one, the first route is used for every domain.");
      const host = field(wrapper, "Relay host", input("text", route.host));
      const port = field(wrapper, "Port", input("number", String(route.port)), "587 (STARTTLS), 465 (TLS from the start) or 25.");
      const username = field(wrapper, "User name", input("text", route.username), "Leave empty if the relay accepts this server without signing in. With a user name, mail is only sent over STARTTLS.");
      const password = field(wrapper, "Password", input("password", ""), row && route.has_password ? "Leave empty to keep the stored password." : "");
      password.autocomplete = "new-password";
      const disabled = checkbox(wrapper, "Disabled", route.disabled);
      showDialog({
        title: row ? "Edit send connector" : "New send connector",
        body: wrapper,
        confirmLabel: "Save",
        onConfirm: () => {
          const next = {
            domain: domain.value.trim(),
            host: host.value.trim(),
            port: Number(port.value) || 25,
            username: username.value.trim(),
            disabled: disabled.checked,
          };
          if (password.value) next.password = password.value;
          const list = routes.slice();
          if (row) list[row.id] = next;
          else list.push(next);
          return saveAll(list, "Send connector saved.");
        },
      });
    };
    main.appendChild(
      toolbar(
        [
          { label: "Refresh", icon: "Refresh", run: render },
          ...(canWrite()
            ? [
                { label: "New", icon: "Add", run: () => edit(null) },
                { label: "Edit", icon: "Edit", run: () => (selected() ? edit(selected()) : toast("Select a connector first.", "warning")) },
                {
                  label: "Delete",
                  icon: "Delete",
                  run: () => {
                    const row = selected();
                    if (!row) return toast("Select a connector first.", "warning");
                    showConfirm("Delete send connector?", `Mail for ${row.domain} goes directly to the recipient's mail servers again.`, "Delete", () => {
                      state.selectedId = null;
                      return saveAll(routes.filter((_, index) => index !== row.id), "Send connector deleted.");
                    });
                  },
                },
              ]
            : []),
        ],
        true,
        () => view.update()
      )
    );
    const view = listView(
      [
        { key: "domain", label: "Domain", width: "28%" },
        { key: "host", label: "Relay host", width: "30%" },
        { key: "auth", label: "Signs in as", width: "24%" },
        { key: "state", label: "State", status: true },
      ],
      rows,
      (row, pane) => {
        pane.textContent = "";
        detailHead(pane, row.domain, "send connector", row.state);
        detailSection(pane, "route", [
          ["Relay host", row.host],
          ["Signs in as", row.auth],
          ["Encryption", row.route.username ? "STARTTLS required" : "STARTTLS when offered"],
        ]);
      }
    );
    main.appendChild(view.element);
  }

  async function loadStatus(main) {
    const [status, system, thresholds] = await Promise.all([
      api("/status"),
      api("/system").catch(() => null),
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
    if (system) main.appendChild(systemPanel(system));
    if (thresholds) {
      state.breaches = thresholds.breaches || [];
      updateBadge();
      main.appendChild(thresholdPanel(thresholds));
      if (canWrite()) {
        const change = node("button", "mt-btn", t("Edit thresholds"));
        change.type = "button";
        change.addEventListener("click", () => thresholdDialog(thresholds.thresholds || {}));
        main.appendChild(change);
      }
    }
    const daily = [];
    for (const bucket of status.daily || []) {
      for (const [counter, value] of Object.entries(bucket.values || {})) daily.push({ day: bucket.day, counter, value });
    }
    const dailySection = section("daily counters");
    dailySection.appendChild(buildTable([{ key: "day", label: "Day", width: "20%" }, { key: "counter", label: "Counter" }, { key: "value", label: "Value", width: "15%" }], daily));
    if (!daily.length) dailySection.appendChild(node("div", "adm-listempty", t("No counters recorded yet.")));
    main.appendChild(dailySection);

    const services = Object.entries(status.dovecot || {}).map(([service, data]) => ({
      service,
      open: data && data.open,
      peak: data && data.peak,
      counters: data && data.counters ? Object.entries(data.counters).map(([key, value]) => `${key}: ${value}`).join(", ") : "-",
    }));
    const serviceSection = section("services");
    serviceSection.appendChild(buildTable([{ key: "service", label: "Service", width: "15%" }, { key: "open", label: "Open", width: "10%" }, { key: "peak", label: "Peak", width: "10%" }, { key: "counters", label: "Counters" }], services));
    if (!services.length) serviceSection.appendChild(node("div", "adm-listempty", t("No service counters available.")));
    main.appendChild(serviceSection);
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
    const intro = node("div", "adm-form__intro", t("Paste PEM data. The server validates the key pair, chain and validity before replacing any file; the TLS listeners reload the files without a restart."));
    form.appendChild(intro);
    const part = node("div", "adm-form__section");
    part.appendChild(node("h3", "", t("certificate")));
    const cert = field(part, "Certificate", textarea("-----BEGIN CERTIFICATE-----"));
    const key = field(part, "Private key", textarea("-----BEGIN PRIVATE KEY-----"));
    const chain = field(part, "Chain (optional)", textarea("-----BEGIN CERTIFICATE-----"));
    const combinedWrap = node("label", "mt-check");
    const combined = document.createElement("input");
    combined.type = "checkbox";
    combinedWrap.append(combined, node("span", "", t("Write leaf and chain into the certificate file")));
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
            render();
            return true;
          } catch (error) {
            handleError(error);
            return false;
          }
        });
      })
    );
    if (canWrite()) form.appendChild(actions);
    const current = node("div");
    main.append(current, form);
    // ACME is the single certificate writer when enabled; manual upload is off.
    const acme = await loadAcmePanel(main);
    if (acme) form.remove();
    current.appendChild(await currentCertificate(acme));
  }

  // The certificate the listeners use now (overview route, ACME or not).
  async function currentCertificate(acme) {
    const part = section("current certificate");
    let cert;
    try {
      cert = await api("/certificate");
    } catch (error) {
      if (error.status === 401) handleError(error);
      part.appendChild(node("p", "adm-hint", error.notConfigured ? t("not configured") : error.message));
      return part;
    }
    if (cert.configured === false) {
      part.appendChild(node("p", "adm-hint", t("No TLS certificate is configured.")));
      return part;
    }
    const days = Math.floor(cert.expires_in_seconds / 86400);
    part.appendChild(
      statusPanel("certificate", [
        ["Valid until", `${new Date(cert.not_after).toLocaleString()} (${t("{count} days", { count: days })})`, { critical: "bad", warning: "warn" }[cert.status] || ""],
        ["Issuer", cert.issuer || "-"],
        ["Names", (cert.names || []).join(", ") || "-"],
        ["Managed by ACME", t(acme ? "Yes" : "No")],
      ])
    );
    return part;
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
    part.appendChild(node("h3", "", t("ACME / Let's Encrypt")));
    const row = (labelText, value) => {
      const line = node("div", "adm-field");
      const box = node("div", "adm-field__control");
      box.appendChild(node("span", "", value === null || value === undefined || value === "" ? "-" : String(value)));
      line.append(node("span", "adm-field__label", t(labelText)), box);
      part.appendChild(line);
    };
    row("Challenge", status.provider ? `${status.challenge} (${status.provider})` : status.challenge);
    row("Domains", (status.domains || []).join(", "));
    row("Certificate valid until", status.not_after ? `${fmtTime(status.not_after)} (${t("{count} days", { count: status.days_remaining })})` : "-");
    row("Renew before", t("{count} days", { count: status.renew_before_days }));
    row("Last attempt", fmtTime(status.last_attempt));
    row("Last result", status.running ? t("running") : status.last_result);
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
    if (canWrite()) panel.appendChild(actions);
    main.appendChild(panel);
    return true;
  }

  async function loadRedis(main) {
    const form = node("form", "adm-form");
    form.addEventListener("submit", (event) => event.preventDefault());
    form.appendChild(node("div", "adm-form__notice", t("Flushing is irreversible. Rate limits, greylisting and statistics stored in Redis start over.")));
    const part = node("div", "adm-form__section");
    part.appendChild(node("h3", "", t("flush")));
    const scope = document.createElement("select");
    scope.className = "mt-select";
    for (const [value, label] of [["all", "Whole database"], ["prefix", "Keys with prefix"]]) {
      const option = node("option", "", t(label));
      option.value = value;
      scope.appendChild(option);
    }
    field(part, "Scope", scope);
    const prefix = field(part, "Prefix", input("text", ""), "Required for the prefix scope, for example rmail:");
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
    if (canWrite()) form.appendChild(actions);
    main.appendChild(form);
  }

  // ---- Rendering -----------------------------------------------------------

  let renderSeq = 0;

  async function render() {
    stopLive();
    if (!session.token) return;
    if (domainSession() && !DOMAIN_PAGES.has(state.route)) {
      state.route = "recipients/mailboxes";
      window.history.replaceState(null, "", `#/${state.route}`);
    }
    const seq = ++renderSeq;
    renderNavigation();
    const title = pageTitle(state.route);
    el("adm-title").textContent = t(primaryForRoute(state.route).label);
    document.title = `${t(title)} - ${t("Rmail admin center")}`;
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
    body.appendChild(node("div", "adm-listempty", t("Loading...")));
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

  // onClose hooks of open dialogs: a dialog that replaces them still settles them.
  const dialogCloseHooks = [];

  // `stack` opens on top of the current dialog (password step-up) instead of replacing it.
  let dialogSerial = 0;
  function showDialog({ title, body, confirmLabel, danger, onConfirm, onClose, stack }) {
    const host = el("adm-dialog-host");
    if (!stack) {
      for (const hook of dialogCloseHooks.splice(0)) hook();
      host.textContent = "";
    }
    if (onClose) dialogCloseHooks.push(onClose);
    // Focus goes back to the control that opened the dialog.
    const opener = document.activeElement;
    const closeDialog = () => {
      if (!host.contains(dialog)) return;
      if (onClose) {
        dialogCloseHooks.splice(dialogCloseHooks.indexOf(onClose), 1);
        onClose();
      }
      if (stack) backdrop.remove();
      else host.textContent = "";
      if (opener?.isConnected) opener.focus();
    };
    const backdrop = node("div", "mt-dialog-backdrop");
    const dialog = node("div", "mt-dialog");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    const head = node("header", "mt-dialog__head");
    const heading = node("h2", "mt-dialog__title", t(title));
    heading.id = `adm-dialog-title-${++dialogSerial}`;
    dialog.setAttribute("aria-labelledby", heading.id);
    head.appendChild(heading);
    const close = button("", "mt-icon-btn", closeDialog);
    close.setAttribute("aria-label", t("Close dialog"));
    close.title = t("Close dialog");
    close.appendChild(icon("Close"));
    head.appendChild(close);
    dialog.appendChild(head);
    const content = node("div", "mt-dialog__body");
    // Strings are always text, never markup.
    if (typeof body === "string") content.appendChild(node("p", "adm-dialog__text", t(body)));
    else content.appendChild(body);
    dialog.appendChild(content);
    const foot = node("footer", "mt-dialog__foot");
    foot.appendChild(button("Cancel", "mt-btn", closeDialog));
    const confirm = button(confirmLabel || "OK", `mt-btn ${danger ? "mt-btn--danger" : "mt-btn--primary"}`, async () => {
      confirm.disabled = true;
      let result;
      try {
        result = await onConfirm?.();
      } finally {
        confirm.disabled = false;
      }
      if (result === false) return;
      closeDialog();
    });
    foot.appendChild(confirm);
    dialog.appendChild(foot);
    backdrop.appendChild(dialog);
    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop) closeDialog();
    });
    // Escape closes; Tab stays inside the modal dialog.
    dialog.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        closeDialog();
        return;
      }
      if (event.key !== "Tab") return;
      const items = [...dialog.querySelectorAll("button, input, select, textarea, a[href], [tabindex]:not([tabindex='-1'])")].filter((item) => !item.disabled && item.offsetParent !== null);
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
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
      control.appendChild(node("span", "", t(item.label)));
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
    stopLive();
    session.token = "";
    session.role = "";
    session.label = "";
    session.domains = [];
    el("adm-dialog-host").textContent = "";
    document.getElementById("adm-flyout")?.remove();
    el("adm-main").textContent = "";
    const overlay = el("adm-login");
    overlay.hidden = false;
    el("adm-login-error").textContent = t(message || "");
    el("adm-login-password").value = "";
    window.setTimeout(() => el("adm-login-username").focus(), 20);
  }

  function enterApp(label, enrolOnly) {
    session.label = label;
    el("adm-login").hidden = true;
    renderChrome();
    if (enrolOnly) {
      // ADMIN_REQUIRE_MFA: this session may only add a second factor.
      const main = el("adm-main");
      main.textContent = "";
      main.appendChild(emptyPanel("Lock", "Set up a second factor", "This server requires two-factor sign-in for admins. Turn on two-factor sign-in, or add a passkey from your account menu, then sign out and sign in again."));
      twoFactorDialog();
      return;
    }
    if (!domainSession()) {
      refreshAlerts();
      // /version needs the monitoring token; the admin API has the version too.
      api("/system").then((system) => (el("adm-footer-version").textContent = system.version || "")).catch(() => {});
    }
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
      if (!username || !password) throw new ApiError(400, t("Enter your admin user and password."), false);
      if (username.includes("@")) {
        throw new ApiError(400, t("Admin users are separate from mailboxes; enter an admin user name, not an email address."), false);
      }
      const codeBox = el("adm-login-code-box");
      const code = codeBox.hidden ? undefined : el("adm-login-code").value.trim();
      const result = await api("/session", "POST", { username, password, code });
      session.token = result.token;
      session.role = result.role || "";
      session.domains = result.domains || [];
      el("adm-login-password").value = "";
      el("adm-login-code").value = "";
      codeBox.hidden = true;
      enterApp(result.username || username, result.mfa_enrollment_required);
    } catch (failure) {
      if (failure.codeRequired) {
        el("adm-login-code-box").hidden = false;
        el("adm-login-code").focus();
        error.textContent = t("Enter the 6-digit code from your authenticator app.");
      } else if (failure.codeReused) {
        error.textContent = t(CODE_REUSED);
      } else if (failure.notConfigured || failure.status === 503) {
        error.textContent = `${t("Admin sign-in is not available on this server.")} ${t(CREATE_ADMIN_HINT)}`;
      } else if (failure.status === 401 && !el("adm-login-code-box").hidden) {
        error.textContent = t("The password or authenticator code was not accepted.");
      } else if (failure.status === 401) {
        error.textContent = `${t("The admin user or password was not accepted.")} ${t(CREATE_ADMIN_HINT)}`;
      } else {
        error.textContent = failure.message;
      }
    } finally {
      submit.disabled = false;
    }
  }

  // ---- Passkeys (WebAuthn) -------------------------------------------------

  const { createPasskey, getPasskey } = window.rmailPasskeys;

  function passkeyError(error) {
    return window.rmailPasskeys.passkeyError(error, "the server");
  }

  async function loginWithPasskey() {
    const error = el("adm-login-error");
    const passkey = el("adm-login-passkey");
    error.textContent = "";
    passkey.disabled = true;
    try {
      if (!window.PublicKeyCredential) throw new Error(t("This browser does not support passkeys."));
      const start = await api("/session/passkey/options", "POST", {});
      let credential;
      try {
        credential = await getPasskey(start.options);
      } catch (failure) {
        throw new Error(passkeyError(failure));
      }
      const result = await api("/session/passkey", "POST", { request: start.request, credential });
      session.token = result.token;
      session.role = result.role || "";
      session.domains = result.domains || [];
      el("adm-login-code-box").hidden = true;
      enterApp(result.username);
    } catch (failure) {
      if (failure.notConfigured) error.textContent = t("Passkey sign-in is not available on this server.");
      else error.textContent = failure.message;
    } finally {
      passkey.disabled = false;
    }
  }

  async function passkeysDialog() {
    let data;
    try {
      data = await api("/session/passkeys");
    } catch (error) {
      if (error.notConfigured) toast("Passkeys are not available on this server.", "error");
      else handleError(error);
      return;
    }
    const wrapper = node("div", "adm-form adm-form--dialog");
    wrapper.appendChild(
      node("p", "adm-dialog__text", t("Passkeys sign you in with your device's screen lock or a security key, without password or authenticator code."))
    );
    const list = node("div", "adm-passkeys");
    for (const passkey of data.passkeys || []) {
      const row = node("div", "adm-statusrow");
      const used = passkey.last_used_at ? `last used ${fmtTime(passkey.last_used_at)}` : "never used";
      row.appendChild(node("span", "", `${passkey.name} (added ${fmtTime(passkey.created_at)}, ${used})`));
      const actions = node("span", "adm-statusrow__value");
      const rename = button("", "mt-icon-btn", () => {
        const form = node("div", "adm-form");
        const name = field(form, "New name for this passkey", input("text", passkey.name));
        showDialog({
          title: "Rename passkey",
          body: form,
          confirmLabel: "Rename",
          stack: true,
          onConfirm: async () => {
            try {
              await api(`/session/passkeys/${passkey.id}`, "PUT", { name: name.value.trim() });
              passkeysDialog();
            } catch (error) {
              toast(error.message, "error");
              return false;
            }
          },
        });
      });
      rename.title = t("Rename passkey");
      rename.setAttribute("aria-label", t("Rename passkey"));
      rename.appendChild(icon("Edit"));
      const remove = button("", "mt-icon-btn", () => {
        showDialog({
          title: "Remove passkey",
          body: node("p", "adm-dialog__text", t("Remove the passkey \"{name}\"?", { name: passkey.name })),
          confirmLabel: "Remove",
          danger: true,
          stack: true,
          onConfirm: async () => {
            try {
              await api(`/session/passkeys/${passkey.id}`, "DELETE");
              toast("Passkey removed.");
              passkeysDialog();
            } catch (error) {
              toast(error.message, "error");
              return false;
            }
          },
        });
      });
      remove.title = t("Remove passkey");
      remove.setAttribute("aria-label", t("Remove passkey"));
      remove.appendChild(icon("Delete"));
      actions.append(rename, remove);
      row.appendChild(actions);
      list.appendChild(row);
    }
    if (!(data.passkeys || []).length) list.appendChild(node("div", "adm-listempty", t("No passkeys yet.")));
    wrapper.appendChild(list);
    const name = field(wrapper, "New passkey name", input("text", ""), "For example \"Work laptop\" or \"Security key\".");
    name.maxLength = 100;
    const password = field(wrapper, "Password", input("password", ""), "Your admin password, to confirm adding a passkey.");
    const code = input("text", "");
    code.inputMode = "numeric";
    code.maxLength = 6;
    code.autocomplete = "one-time-code";
    field(wrapper, "Authenticator code", code, "Only when two-factor sign-in is on.");
    showDialog({
      title: "Passkeys",
      body: wrapper,
      confirmLabel: "Add passkey",
      onConfirm: async () => {
        if (!name.value.trim()) {
          toast("Give the new passkey a name.", "error");
          return false;
        }
        if (!password.value) {
          toast("Enter your password to add a passkey.", "error");
          return false;
        }
        try {
          const confirm = { password: password.value };
          if (code.value.trim()) confirm.code = code.value.trim();
          const start = await api("/session/passkeys/options", "POST", confirm);
          let credential;
          try {
            credential = await createPasskey(start.options);
          } catch (failure) {
            throw new Error(passkeyError(failure));
          }
          await api("/session/passkeys", "POST", { request: start.request, name: name.value.trim(), credential });
          toast("Passkey added.");
          passkeysDialog();
          return false;
        } catch (error) {
          if (error.status === 401 && error.message === "sign in first") handleError(error);
          else if (error.codeRequired) toast("Enter the code from your authenticator app.", "error");
          else if (error.codeReused) toast(CODE_REUSED, "error");
          else if (error.status === 401) toast("The password or code was not accepted.", "error");
          else toast(error.message, "error");
          return false;
        }
      },
    });
  }

  const CREATE_ADMIN_HINT = "If no admin exists yet, create one on the server with: rmail admin add <username>";
  const CODE_REUSED = "This code was already used. Wait for the next code.";

  async function signOut() {
    let message = "You have signed out.";
    try {
      if (session.token) await api("/session", "DELETE");
    } catch (error) {
      // 401: the session is already gone. Anything else left it valid on the server.
      if (error.status !== 401) message = "Signed out here, but the server did not confirm it. The session may stay valid until it expires.";
    }
    showLogin(message);
  }

  // Applied in place: a reload would end the session (the token lives only here).
  function setLanguage(value) {
    window.RmailI18n.setLanguage(value);
    window.RmailI18n.translatePage(document.body);
    render();
  }

  function bindGlobal() {
    el("adm-login-form").addEventListener("submit", login);
    el("adm-login-passkey").addEventListener("click", loginWithPasskey);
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
          ...[["", "Language: automatic"], ["en", "Language: English"], ["de", "Language: Deutsch"]].map(([value, label]) => ({
            label,
            icon: window.RmailI18n.chosen() === value ? "CheckMark" : "Globe",
            action: () => setLanguage(value),
          })),
          { separator: true },
          { label: "Open mail", icon: "Mail", href: "/web/" },
        ]);
      } else if (action === "me") {
        openFlyout(target, [
          { label: session.role ? t("Role: {role}", { role: roleText(session.role, session.domains) }) : "Signed in", icon: "Contact" },
          { label: "Two-factor sign-in", icon: "Permissions", action: twoFactorDialog },
          { label: "Passkeys", icon: "Lock", action: passkeysDialog },
          { separator: true },
          { label: "Sign out", icon: "SignOut", action: signOut },
        ]);
      }
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        document.getElementById("adm-flyout")?.remove();
        for (const hook of dialogCloseHooks.splice(0)) hook();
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
      state.mailbox = null;
      render();
    });
  }

  function init() {
    bindGlobal();
    state.route = routeFromHash();
    showLogin("");
  }

  init();
})();
