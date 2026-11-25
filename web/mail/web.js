(() => {
  "use strict";

  // Rmail web client: mailbox sign-in, folders, message list, reading pane and
  // message actions over /api/v1/user/*. The session token lives in this tab's
  // sessionStorage only (cleared on sign-out or a 401).

  const el = (id) => document.getElementById(id);
  // Interface language (i18n.js): English text is the key.
  const i18n = window.RmailI18n || { t: (text) => text, folderName: (name) => (name.toUpperCase() === "INBOX" ? "Inbox" : name) };
  const t = (text, vars) => i18n.t(text, vars);
  // Dates in the interface language: the browser's own locale when it is in that language.
  const LOCALE = (navigator.language || "").toLowerCase().startsWith(i18n.lang || "en") ? [] : i18n.lang;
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
  // Label and folder colours, and folder icons: the same lists the server accepts.
  const STYLE_COLORS = [
    ["#d13438", "Red"], ["#ca5010", "Orange"], ["#c19c00", "Yellow"], ["#498205", "Green"],
    ["#038387", "Teal"], ["#0078d4", "Blue"], ["#8764b8", "Purple"], ["#69797e", "Grey"],
  ];
  const FOLDER_STYLE_ICONS = [
    ["Folder", "Folder"], ["FavoriteStar", "Star"], ["Work", "Work"], ["Home", "Home"],
    ["People", "People"], ["Airplane", "Travel"], ["Calendar", "Calendar"], ["Tag", "Tag"],
    ["Lock", "Lock"], ["Bookmarks", "Bookmarks"], ["Mail", "Mail"], ["Archive", "Archive folder"],
  ];
  // Pinned mail is the IMAP keyword $Pinned; labels are keywords without "$".
  const PINNED = "$Pinned";
  const COLLAPSED_KEY = "rmail.web.collapsed";
  const state = {
    token: null,
    address: "",
    // A shared mailbox on screen (read-only), or null for the own one.
    shared: null,
    // Bumped on every mailbox switch; answers to older mail calls are dropped.
    mailboxGen: 0,
    folders: [],
    folder: "INBOX",
    messages: [],
    total: 0,
    offset: 0,
    selected: null,
    // All messages of the open conversation (delete/move act on them).
    selectedUids: [],
    // Ticked conversations for bulk actions: first uid -> all its uids.
    checked: new Map(),
    // Where a Shift+click range starts, and the conversations as listed.
    anchor: null,
    rowGroups: [],
    // A server search on screen ({q, all, terms}), and the folder it started from.
    search: null,
    searchHome: "INBOX",
    // Quick filter of the listed mail: all, unread, flagged, attachments, contacts.
    filter: "all",
    // Lowercased addresses of the contacts (the "From contacts" filter), loaded once.
    contactAddresses: null,
    threads: localSetting("rmail.web.threads") === "1",
    allFolders: false,
    canned: [],
    // From the preferences: label name -> colour, folder -> { color, icon, favorite, order, count }.
    labelColors: {},
    folderStyles: {},
    // Folder -> { archive, archive_days, retention, retention_days }, applied by the server.
    folderPolicies: {},
  };

  // Per-browser conveniences; the page works without storage.
  function localSetting(key, value) {
    try {
      if (value !== undefined) window.localStorage.setItem(key, value);
      return window.localStorage.getItem(key);
    } catch (_) {
      return null;
    }
  }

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
    span.className = `icon icon--${name}`;
    span.setAttribute("aria-hidden", "true");
    return span;
  }

  function node(tag, className, text) {
    const item = document.createElement(tag);
    if (className) item.className = className;
    if (text !== undefined) item.textContent = text;
    return item;
  }

  // `undo` adds an Undo button and keeps the toast for 8 seconds.
  function toast(message, kind, undo) {
    const item = node("div", kind === "error" ? "mt-toast mt-toast--error" : "mt-toast");
    item.appendChild(icon(kind === "error" ? "Error" : "Info"));
    item.appendChild(node("span", "", message));
    if (undo) {
      const button = node("button", "mt-btn mt-btn--link mt-toast__undo", t("Undo"));
      button.type = "button";
      button.addEventListener("click", () => {
        item.remove();
        undo();
      });
      item.appendChild(button);
    }
    el("web-toast-host").appendChild(item);
    window.setTimeout(() => item.remove(), undo ? 8000 : 4200);
  }

  // Own-account routes that never carry a shared mailbox's folder or uid.
  const OWN_ROUTES = ["/mail/prefs", "/mail/identities", "/mail/settings", "/mail/shared"];

  async function api(path, options) {
    const opts = options || {};
    const headers = {};
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    // In a shared mailbox every mail call names it, so the server reads it or
    // refuses (writes, sending) instead of acting on the own mailbox.
    const scoped = path.startsWith("/mail/") && !OWN_ROUTES.includes(path.split("?")[0]);
    if (state.shared && scoped) headers["X-Rmail-Mailbox"] = state.shared;
    // An answer about the mailbox shown before a switch never completes, so
    // no caller renders or acts on another mailbox's folders or uids.
    const generation = state.mailboxGen;
    const stale = () => scoped && generation !== state.mailboxGen;
    if (opts.body) headers["Content-Type"] = "application/json";
    const response = await fetch(`/api/v1/user${path}`, {
      method: opts.method || "GET",
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
    if (response.status === 401 && state.token) {
      signOut(false);
      throw new Error(t("Your session has ended. Sign in again."));
    }
    if (stale()) return new Promise(() => {});
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      if (stale()) return new Promise(() => {});
      throw new Error(data.error || t("Request failed ({status})", { status: response.status }));
    }
    if (opts.raw) return response;
    const data = response.status === 204 ? null : await response.json();
    if (stale()) return new Promise(() => {});
    return data;
  }

  // ---- sign-in -------------------------------------------------------------

  function showSignIn() {
    if (el("web-signin")) return;
    const overlay = node("div", "mt-login");
    overlay.id = "web-signin";
    const brand = node("div", "mt-login__brand", "Rmail");
    brand.appendChild(node("i", "", "."));
    overlay.append(brand, node("div", "mt-login__foot", t("Mail · Calendar · Contacts")));
    const panel = node("div", "mt-login__box");
    const word = node("div", "mt-login__word", "Rmail");
    word.appendChild(node("i", "", "."));
    panel.appendChild(word);
    panel.appendChild(node("h1", "", t("Hello again")));
    panel.appendChild(node("p", "", t("Use your mailbox address and password.")));
    const form = node("form", "mt-login__fields");
    const address = node("input", "mt-input");
    address.type = "email";
    address.required = true;
    address.autocomplete = "username";
    address.placeholder = t("Mailbox address");
    address.setAttribute("aria-label", t("Mailbox address"));
    const password = node("input", "mt-input");
    password.type = "password";
    password.required = true;
    password.autocomplete = "current-password";
    password.placeholder = t("Password");
    password.setAttribute("aria-label", t("Password"));
    const submit = node("button", "mt-btn mt-btn--primary", t("Sign in"));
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
    const passkey = node("button", "mt-btn", t("Sign in with a passkey"));
    passkey.type = "button";
    passkey.addEventListener("click", async () => {
      passkey.disabled = true;
      try {
        const start = await api("/session/passkey/options", { method: "POST", body: {} });
        const credential = await getPasskey(start.options).catch((error) => {
          throw new Error(passkeyError(error));
        });
        const session = await api("/session/passkey", { method: "POST", body: { request: start.request, credential } });
        startSession(session.token, session.address);
      } catch (error) {
        toast(error.message, "error");
      } finally {
        passkey.disabled = false;
      }
    });
    panel.appendChild(passkey);
    overlay.appendChild(panel);
    document.body.appendChild(overlay);
    loginScene(overlay);
    address.focus();
  }

  // Sign-in backdrop: drifting topographic contour lines in Arctic blue, drawn on
  // the GPU. Without WebGL the dotted backdrop stays; with reduced motion it is a still.
  const SCENE_SHADER = `precision mediump float;
uniform vec2 R; uniform float T;
float h1(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453);}
float noise(vec2 p){vec2 i=floor(p),f=fract(p);vec2 u=f*f*(3.-2.*f);
 return mix(mix(h1(i),h1(i+vec2(1.,0.)),u.x),mix(h1(i+vec2(0.,1.)),h1(i+1.),u.x),u.y);}
float fbm(vec2 p){float v=0.,a=.5;mat2 m=mat2(1.6,1.2,-1.2,1.6);for(int i=0;i<5;i++){v+=a*noise(p);p=m*p;a*=.5;}return v;}
vec3 arctic(float t){t=clamp(t,0.,1.);
 vec3 c0=vec3(.03,.055,.1),c1=vec3(.025,.17,.38),c2=vec3(.043,.42,.8),c3=vec3(.29,.62,.94),c4=vec3(.82,.92,1.);
 return t<.25?mix(c0,c1,t*4.):t<.5?mix(c1,c2,(t-.25)*4.):t<.75?mix(c2,c3,(t-.5)*4.):mix(c3,c4,(t-.75)*4.);}
void main(){vec2 uv=gl_FragCoord.xy/R;vec2 p=(gl_FragCoord.xy-.5*R)/R.y;
 vec2 q=p*2.3;float hgt=fbm(q*.8+vec2(T*.04,T*.02))+.15*fbm(q*1.8-T*.03);float lv=hgt*12.;
 float f=abs(fract(lv)-.5);float line=smoothstep(.09,0.,f);float major=mod(floor(lv+.5),5.)<.5?1.:0.;
 vec3 col=(arctic(.05+hgt*.2)+arctic(.78)*line*(.22+.5*major))*.72;
 col*=1.-.55*pow(length(uv-.5)*1.15,2.2);
 col+=(h1(gl_FragCoord.xy+fract(T)*61.)-.5)*.03;
 gl_FragColor=vec4(max(col,0.),1.);}`;

  function loginScene(overlay) {
    const canvas = node("canvas", "mt-login__scene");
    canvas.setAttribute("aria-hidden", "true");
    const gl = canvas.getContext("webgl", { antialias: false, alpha: false });
    if (!gl) return;
    const shader = (type, source) => {
      const s = gl.createShader(type);
      gl.shaderSource(s, source);
      gl.compileShader(s);
      return gl.getShaderParameter(s, gl.COMPILE_STATUS) ? s : null;
    };
    const vs = shader(gl.VERTEX_SHADER, "attribute vec2 a;void main(){gl_Position=vec4(a,0.,1.);}");
    const fs = shader(gl.FRAGMENT_SHADER, SCENE_SHADER);
    if (!vs || !fs) return;
    const program = gl.createProgram();
    gl.attachShader(program, vs);
    gl.attachShader(program, fs);
    gl.bindAttribLocation(program, 0, "a");
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return;
    gl.useProgram(program);
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
    const res = gl.getUniformLocation(program, "R");
    const time = gl.getUniformLocation(program, "T");
    overlay.prepend(canvas);
    overlay.classList.add("has-scene");
    const still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const started = performance.now();
    const draw = (now) => {
      // The scene ends with the sign-in screen; free the GPU context.
      if (!canvas.isConnected) {
        const lose = gl.getExtension("WEBGL_lose_context");
        if (lose) lose.loseContext();
        return;
      }
      // shortcut: renders at 3/4 of the screen's pixels and caps at 1x density to stay light on laptops.
      const scale = 0.75;
      const width = Math.round(canvas.clientWidth * scale);
      const height = Math.round(canvas.clientHeight * scale);
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
      }
      if (!document.hidden) {
        gl.viewport(0, 0, width, height);
        gl.uniform2f(res, width, height);
        gl.uniform1f(time, 77 + ((now - started) / 1000) * 0.5);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
      }
      if (!still) requestAnimationFrame(draw);
    };
    requestAnimationFrame(draw);
  }

  // ---- passkeys (WebAuthn) ---------------------------------------------------

  const { createPasskey, getPasskey } = window.rmailPasskeys;

  function passkeyError(error) {
    // passkeys.js is shared with the admin page and returns English; its fixed messages are keys here.
    return t(window.rmailPasskeys.passkeyError(error, "the mail server"));
  }

  // Settings section: set up this mailbox on a phone. A one-time profile link
  // as a QR code (iPhone, iPad) and the manual settings (Android).
  function qrImage(svg, label) {
    const image = node("img", "web-qr");
    image.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
    image.alt = label;
    image.width = 200;
    image.height = 200;
    return image;
  }

  function deviceSetupSection(onAppPassword) {
    const section = node("section", "web-settings__section");
    section.appendChild(node("h3", "", t("Set up a phone or tablet")));
    section.appendChild(
      node("p", "web-setting__hint", t("The profile is not signed, so iOS shows it as \"Unverified\". Without an app password it contains no password: the device asks for it."))
    );
    const kind = node("select", "mt-select");
    for (const [value, label] of [["imap", "Mail, calendar and contacts (IMAP, CalDAV, CardDAV)"], ["exchange", "Exchange ActiveSync"]]) {
      const option = node("option", "", t(label));
      option.value = value;
      kind.appendChild(option);
    }
    kind.setAttribute("aria-label", t("Account type"));
    const withPassword = node("input", "");
    withPassword.type = "checkbox";
    const withLabel = node("label", "web-setting");
    withLabel.append(withPassword, node("span", "", t("Create an app password for this device")));
    const current = node("input", "mt-input");
    current.type = "password";
    current.autocomplete = "current-password";
    const currentRow = labelled(t("Current password") + " ", current);
    const warning = node("p", "web-setting__hint", t("The profile then contains a new app password: install it only on your own device."));
    currentRow.hidden = true;
    warning.hidden = true;
    withPassword.addEventListener("change", () => {
      currentRow.hidden = !withPassword.checked;
      warning.hidden = !withPassword.checked;
    });
    const result = node("div", "");
    // One request at a time, and the account type is fixed while it runs, so no
    // reply (and no app password in it) is ever discarded.
    const busy = (on) => {
      for (const control of [kind, show, download]) control.disabled = on;
    };
    const request = async () => {
      const body = { exchange: kind.value === "exchange" };
      if (withPassword.checked) {
        if (!current.value) throw new Error(t("Enter your current password to create an app password."));
        Object.assign(body, { app_password: true, current: current.value });
        // Cleared before the request: one app password per click.
        withPassword.checked = false;
        current.value = "";
        currentRow.hidden = true;
        warning.hidden = true;
      }
      busy(true);
      try {
        const data = await api("/device-setup", { method: "POST", body });
        if (data.app_password) {
          toast(t("App password \"{name}\" created. It is only in this profile.", { name: data.app_password.name }));
          if (onAppPassword) onAppPassword();
        }
        return data;
      } finally {
        busy(false);
      }
    };
    // Only the latest request for the current account type is shown.
    let generation = 0;
    kind.addEventListener("change", () => {
      generation += 1;
      result.textContent = "";
    });
    const show = node("button", "mt-btn", t("Show QR code"));
    show.type = "button";
    show.addEventListener("click", async () => {
      const seq = ++generation;
      try {
        const data = await request();
        if (seq !== generation) return;
        result.textContent = "";
        result.append(
          node("h4", "", t("iPhone and iPad")),
          qrImage(data.qr, t("QR code for the iPhone and iPad profile")),
          node("p", "web-setting__hint", t("Scan with the camera within {minutes} minutes. The link works once.", { minutes: Math.round(data.expires_in / 60) })),
          node("h4", "", t("Android and other apps"))
        );
        const m = data.manual;
        const lines = [`${t("Email address")}: ${m.email}`, `${t("Username")}: ${m.username}`];
        if (m.imap) lines.push(`IMAP: ${m.imap.host}:${m.imap.port} (${m.imap.security})`);
        if (m.smtp) lines.push(`SMTP: ${m.smtp.host}:${m.smtp.port} (${m.smtp.security})`);
        if (m.dav) lines.push(`CalDAV/CardDAV: ${m.dav}`);
        if (m.activesync) lines.push(`${t("ActiveSync server")}: ${m.activesync}`);
        for (const line of lines) result.appendChild(node("p", "web-setting__hint", line));
        result.appendChild(qrImage(data.manual_qr, t("QR code with the manual settings")));
      } catch (error) {
        toast(error.message, "error");
      }
    });
    const download = node("button", "mt-btn", t("Download profile"));
    download.type = "button";
    download.addEventListener("click", async () => {
      try {
        // A fresh link, so the QR code shown stays usable.
        const data = await request();
        const link = node("a", "");
        link.href = data.path;
        link.download = "rmail.mobileconfig";
        document.body.appendChild(link);
        link.click();
        link.remove();
      } catch (error) {
        toast(error.message, "error");
      }
    });
    const row = node("div", "web-setting__row");
    row.append(kind, show, download);
    section.append(withLabel, currentRow, warning, row, result);
    return section;
  }

  // Settings section: the mailbox's app passwords for mail apps (IMAP, SMTP,
  // calendar, contacts, ActiveSync). Shown once when created; never for the webmail.
  async function appPasswordSection() {
    const section = node("section", "web-settings__section");
    section.appendChild(node("h3", "", t("App passwords")));
    section.appendChild(
      node("p", "web-setting__hint", t("A separate password for each mail app, which you can revoke on its own. App passwords do not sign in to this webmail."))
    );
    const list = node("div", "");
    const shown = node("div", "");
    section.append(list, shown);
    const render = async () => {
      list.textContent = "";
      let data;
      try {
        data = await api("/app-passwords");
      } catch (error) {
        list.appendChild(node("p", "web-setting__hint", error.message));
        return;
      }
      if (!data.app_passwords.length) list.appendChild(node("p", "web-setting__hint", t("No app passwords yet.")));
      for (const entry of data.app_passwords) {
        const row = node("div", "web-setting__row");
        const created = new Date(entry.created * 1000).toLocaleString(LOCALE);
        const used = entry.last_used ? t("last used {when}", { when: new Date(entry.last_used * 1000).toLocaleString(LOCALE) }) : t("never used");
        row.appendChild(node("span", "", `${entry.name} (${t("created {when}", { when: created })}, ${used})`));
        const remove = node("button", "mt-icon-btn");
        remove.type = "button";
        remove.title = t("Revoke app password");
        remove.setAttribute("aria-label", t("Revoke app password"));
        remove.appendChild(icon("Delete"));
        remove.addEventListener("click", async () => {
          if (!window.confirm(t("Revoke the app password \"{name}\"? Apps using it are signed out.", { name: entry.name }))) return;
          try {
            await api(`/app-passwords/${entry.id}`, { method: "DELETE" });
            render();
          } catch (error) {
            toast(error.message, "error");
          }
        });
        row.appendChild(remove);
        list.appendChild(row);
      }
    };
    const name = node("input", "mt-input");
    name.maxLength = 100;
    name.placeholder = t("For example: Phone mail app");
    section.appendChild(labelled(t("New app password name") + " ", name));
    const password = node("input", "mt-input");
    password.type = "password";
    password.autocomplete = "current-password";
    section.appendChild(labelled(t("Current password") + " ", password));
    const add = node("button", "mt-btn", t("Create app password"));
    add.type = "button";
    add.addEventListener("click", async () => {
      if (!name.value.trim()) {
        toast(t("Give the new app password a name."), "error");
        return;
      }
      if (!password.value) {
        toast(t("Enter your current password to create an app password."), "error");
        return;
      }
      add.disabled = true;
      try {
        const created = await api("/app-passwords", { method: "POST", body: { name: name.value.trim(), current: password.value } });
        name.value = "";
        password.value = "";
        shown.textContent = "";
        const secret = node("code", "", created.password);
        // Not left on screen: gone after two minutes (and with the panel when Settings closes).
        window.setTimeout(() => {
          if (shown.contains(secret)) shown.textContent = "";
        }, 120000);
        const copy = node("button", "mt-btn", t("Copy"));
        copy.type = "button";
        copy.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(secret.textContent);
            toast(t("Copied."));
          } catch (_error) {
            toast(t("Copying failed. Select the password and copy it."), "error");
          }
        });
        const row = node("div", "web-setting__row");
        row.append(secret, copy);
        shown.append(
          node("p", "web-setting__hint", t("App password for \"{name}\". Enter it in the app now: it is not shown again.", { name: created.name })),
          row
        );
        render();
      } catch (error) {
        toast(error.message, "error");
      } finally {
        add.disabled = false;
      }
    });
    section.appendChild(add);
    await render();
    return { section, render };
  }

  // Settings section: list, add, rename and remove the mailbox's passkeys.
  async function passkeySection() {
    const section = node("section", "web-settings__section");
    section.appendChild(node("h3", "", t("Passkeys")));
    section.appendChild(
      node("p", "web-setting__hint", t("Sign in with your device's screen lock or a security key instead of your password. Changing your password removes your passkeys."))
    );
    const list = node("div", "");
    section.appendChild(list);
    const render = async () => {
      list.textContent = "";
      let data;
      try {
        data = await api("/passkeys");
      } catch (error) {
        list.appendChild(node("p", "web-setting__hint", error.message));
        return;
      }
      if (!data.passkeys.length) list.appendChild(node("p", "web-setting__hint", t("No passkeys yet.")));
      for (const passkey of data.passkeys) {
        const row = node("div", "web-setting__row");
        const used = passkey.last_used_at ? t("last used {when}", { when: new Date(passkey.last_used_at * 1000).toLocaleString(LOCALE) }) : t("never used");
        row.appendChild(node("span", "", `${passkey.name} (${used})`));
        const rename = node("button", "mt-icon-btn");
        rename.type = "button";
        rename.title = t("Rename passkey");
        rename.setAttribute("aria-label", t("Rename passkey"));
        rename.appendChild(icon("Edit"));
        rename.addEventListener("click", async () => {
          const name = window.prompt(t("New name for this passkey"), passkey.name);
          if (name === null) return;
          try {
            await api(`/passkeys/${passkey.id}`, { method: "PUT", body: { name: name.trim() } });
            render();
          } catch (error) {
            toast(error.message, "error");
          }
        });
        const remove = node("button", "mt-icon-btn");
        remove.type = "button";
        remove.title = t("Remove passkey");
        remove.setAttribute("aria-label", t("Remove passkey"));
        remove.appendChild(icon("Delete"));
        remove.addEventListener("click", async () => {
          if (!window.confirm(t("Remove the passkey \"{name}\"?", { name: passkey.name }))) return;
          try {
            await api(`/passkeys/${passkey.id}`, { method: "DELETE" });
            render();
          } catch (error) {
            toast(error.message, "error");
          }
        });
        row.append(rename, remove);
        list.appendChild(row);
      }
    };
    const name = node("input", "mt-input");
    name.maxLength = 100;
    name.placeholder = t("For example: Work laptop");
    section.appendChild(labelled(t("New passkey name") + " ", name));
    const password = node("input", "mt-input");
    password.type = "password";
    password.autocomplete = "current-password";
    section.appendChild(labelled(t("Current password") + " ", password));
    const add = node("button", "mt-btn", t("Add passkey"));
    add.type = "button";
    add.addEventListener("click", async () => {
      if (!name.value.trim()) {
        toast(t("Give the new passkey a name."), "error");
        return;
      }
      if (!password.value) {
        toast(t("Enter your current password to add a passkey."), "error");
        return;
      }
      add.disabled = true;
      try {
        const start = await api("/passkeys/options", { method: "POST", body: { password: password.value } });
        password.value = "";
        const credential = await createPasskey(start.options).catch((error) => {
          throw new Error(passkeyError(error));
        });
        await api("/passkeys", { method: "POST", body: { request: start.request, name: name.value.trim(), credential } });
        name.value = "";
        toast(t("Passkey added."));
        render();
      } catch (error) {
        toast(error.message, "error");
      } finally {
        add.disabled = false;
      }
    });
    section.appendChild(add);
    await render();
    return section;
  }

  function startSession(token, address) {
    state.token = token;
    state.address = address || "";
    storage("set", token);
    const overlay = el("web-signin");
    if (overlay) overlay.remove();
    document.body.classList.add("web--in");
    el("web-me-name").textContent = state.address || t("Signed in");
    api("/mail/prefs")
      .then((prefs) => {
        state.signature = prefs.signature || "";
        state.canned = prefs.canned || [];
        state.labelColors = prefs.label_colors || {};
        state.folderStyles = prefs.folder_styles || {};
        state.folderPolicies = prefs.folder_policies || {};
        if (state.folders.length) renderFolders();
        if (state.messages.length) renderList();
        if (!state.address && prefs.address) state.address = prefs.address;
        el("web-me-name").textContent = prefs.display_name || prefs.mailbox_name || state.address || t("Signed in");
      })
      .catch(() => {});
    el("web-search").disabled = false;
    el("web-unread-toggle").disabled = false;
    el("web-thread-toggle").disabled = false;
    el("web-thread-toggle").setAttribute("aria-pressed", String(state.threads));
    document.querySelector('.web-commandbar [data-action="compose"]').disabled = false;
    document.querySelector('[data-action="new-folder"]').disabled = false;
    el("web-list-empty").hidden = true;
    loadFolders().then(() => openFolder(state.folder));
    streamMail();
    loadSharedMailboxes();
  }

  // Mailboxes an admin shared with this user: a switcher beside the brand.
  async function loadSharedMailboxes() {
    const data = await api("/mail/shared").catch(() => null);
    document.getElementById("web-mailbox")?.remove();
    if (!data || !data.mailboxes.length) return;
    const select = node("select", "mt-select web-mailbox");
    select.id = "web-mailbox";
    select.setAttribute("aria-label", t("Mailbox"));
    for (const address of [state.address, ...data.mailboxes]) {
      const option = node("option", "", address === state.address ? t("My mailbox") : address);
      option.value = address === state.address ? "" : address;
      select.appendChild(option);
    }
    select.addEventListener("change", () => {
      // An open message would keep folder/uid references of the other mailbox.
      if (el("web-compose")) {
        select.value = state.shared || "";
        return toast(t("Close the message you are writing first."), "error");
      }
      switchMailbox(select.value || null);
    });
    el("web-delegated").after(select);
  }

  function switchMailbox(address) {
    state.mailboxGen += 1;
    state.shared = address;
    const badge = el("web-delegated");
    badge.hidden = !address;
    badge.title = address ? t("Shared mailbox {address}, read-only", { address }) : "";
    state.folder = "INBOX";
    state.search = null;
    state.selected = null;
    state.selectedUids = [];
    state.checked.clear();
    state.anchor = null;
    state.rowGroups = [];
    state.messages = [];
    state.folders = [];
    // Nothing of the previous mailbox stays on screen or clickable.
    el("web-messages").textContent = "";
    el("web-messages").classList.remove("is-search-all");
    el("web-nav").textContent = "";
    el("web-search").value = "";
    el("web-search-clear").hidden = true;
    otherLoad++; // drops "Other results" still loading
    el("web-other").hidden = true;
    el("web-other").textContent = "";
    knownSenders = null;
    lastUnread = null;
    clearReading();
    loadFolders()
      .then(() => openFolder("INBOX"))
      .catch((error) => toast(error.message, "error"));
  }

  async function signOut(revoke) {
    if (revoke && state.token) await api("/session", { method: "DELETE" }).catch(() => {});
    state.token = null;
    state.shared = null;
    el("web-delegated").hidden = true;
    document.getElementById("web-mailbox")?.remove();
    if (streamAbort) streamAbort.abort();
    recentRecipients = null;
    knownSenders = null;
    contactsCache = [];
    storage("clear");
    document.body.classList.remove("web--in");
    el("web-me-name").textContent = t("Not signed in");
    el("web-nav").textContent = "";
    el("web-messages").textContent = "";
    otherLoad++; // drops "Other results" still loading
    el("web-other").hidden = true;
    el("web-other").textContent = "";
    clearReading();
    // Open dialogs (message source, previews) must not outlive the session.
    el("web-dialog-host").textContent = "";
    showSignIn();
  }

  // ---- folders -------------------------------------------------------------

  // "INBOX.IT" -> "Inbox / IT": subfolders use "." as the separator.
  function folderLabel(name) {
    return name.split(".").map((part, i) => (i === 0 ? i18n.folderName(part) : part)).join(" / ");
  }

  // Children directly under their parent. Siblings in their chosen order (Move up/down),
  // else top-level folders in the server's order and subfolders by name.
  function folderTree(folders) {
    const rank = new Map();
    folders.forEach((folder, i) => {
      const top = folder.name.split(".")[0].toLowerCase();
      if (!rank.has(top)) rank.set(top, i);
    });
    const order = (path) => state.folderStyles[path]?.order || Infinity;
    return folders.slice().sort((a, b) => {
      const pa = a.name.split(".");
      const pb = b.name.split(".");
      for (let i = 0; i < Math.min(pa.length, pb.length); i++) {
        if (i === 0 ? pa[0].toLowerCase() === pb[0].toLowerCase() : pa[i] === pb[i]) continue;
        const byDefault = i === 0 ? rank.get(pa[0].toLowerCase()) - rank.get(pb[0].toLowerCase()) : pa[i].localeCompare(pb[i]);
        // Infinity - Infinity is NaN: neither has an order, so the default decides.
        return order(pa.slice(0, i + 1).join(".")) - order(pb.slice(0, i + 1).join(".")) || byDefault;
      }
      return pa.length - pb.length;
    });
  }

  // Standard folders always show; others when subscribed (shared with IMAP apps) or
  // holding unread mail, so folders that Sieve fileinto created are not missed.
  function folderShown(folder) {
    return state.allFolders || folder.subscribed || folder.unread > 0 || folder.name === state.folder || FOLDER_ICONS[folder.name.toLowerCase()];
  }

  // The listed folders sharing `name`'s parent, in list order.
  function folderSiblings(name) {
    const parent = (n) => n.slice(0, Math.max(0, n.lastIndexOf(".")));
    return folderTree(state.folders).filter((f) => parent(f.name) === parent(name) && folderShown(f));
  }

  // The number on a folder: unread mail, or all mail when the folder's count says "total".
  function folderCount(folder, children = []) {
    const key = state.folderStyles[folder.name]?.count === "total" ? "total" : "unread";
    return children.reduce((sum, f) => sum + f[key], folder[key]);
  }

  // A folder's icon: its chosen style, else the standard one.
  function folderIcon(name) {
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

  async function loadFolders() {
    const data = await api("/mail/folders");
    state.folders = data.folders;
    renderFolders();
  }

  function renderFolders() {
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
      nav.querySelector(`.web-nav__item[data-folder="${CSS.escape(name)}"]:not([data-favorite])`)?.focus();
    };
    const shown = folderShown;
    const hidden = data.folders.filter((folder) => !shown(folder)).length;
    // Inside a collapsed parent that is itself listed: hidden.
    const folded = (folder) => data.folders.some((p) => collapsed.has(p.name) && shown(p) && under(p.name, folder.name));
    // Favorites: a flat copy at the top; the folder also stays in its place below.
    const favorites = folderTree(data.folders).filter((folder) => state.folderStyles[folder.name]?.favorite);
    if (favorites.length) {
      const group = node("div", "web-nav__group");
      const head = node("div", "web-nav__grouphead");
      head.appendChild(node("span", "", t("Favorites")));
      group.appendChild(head);
      for (const folder of favorites) {
        const item = node("button", "web-nav__item");
        item.type = "button";
        item.dataset.folder = folder.name;
        item.dataset.favorite = "1";
        if (folder.name === state.folder) item.classList.add("is-selected");
        if (folder.unread > 0) item.classList.add("is-unread");
        item.appendChild(folderIcon(folder.name));
        item.appendChild(node("span", "web-nav__name", folderLabel(folder.name)));
        const count = folderCount(folder);
        if (count > 0) item.appendChild(node("span", "web-nav__count", String(count)));
        item.addEventListener("click", () => openFolder(folder.name));
        item.addEventListener("contextmenu", (event) => {
          event.preventDefault();
          folderMenu(null, folder.name, { x: event.clientX, y: event.clientY });
        });
        group.appendChild(item);
      }
      nav.appendChild(group);
    }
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
      const count = folderCount(folder, closed ? children : []);
      if (count > 0) item.appendChild(node("span", "web-nav__count", String(count)));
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
    return (match ? match[1] : from).trim() || t("(unknown sender)");
  }

  // ---- pins and labels (IMAP keywords) -----------------------------------------

  const isLabel = (keyword) => !/^[$\\]/.test(keyword);
  const hasKeyword = (message, keyword) => (message.keywords || []).some((k) => k.toLowerCase() === keyword.toLowerCase());
  // An IMAP atom of up to 64 characters, not starting with "$" (reserved for keywords like $Pinned).
  const validLabel = (name) => name.length <= 64 && /^[\x21-\x7e]+$/.test(name) && !/^\$|[(){%*"\\\]]/.test(name);

  // The chosen colour, else a steady one from the palette.
  function labelColor(name) {
    if (state.labelColors[name]) return state.labelColors[name];
    let hash = 0;
    for (const ch of name) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
    return STYLE_COLORS[hash % STYLE_COLORS.length][0];
  }

  function labelChips(keywords) {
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

  async function saveStyles(body) {
    try {
      await api("/mail/styles", { method: "POST", body });
      return true;
    } catch (error) {
      toast(error.message, "error");
      return false;
    }
  }

  // "Label ›": every label with a tick when all selected messages have it.
  function labelChoices() {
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

  async function openFolder(name) {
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
  function pageSize() {
    return state.threads ? 200 : PAGE;
  }

  async function loadMessages() {
    try {
      const data = await api(
        `/mail/messages?folder=${encodeURIComponent(state.folder)}&offset=${state.offset}&limit=${pageSize()}`
      );
      state.messages = data.messages;
      state.total = data.total;
      renderList();
    } catch (error) {
      toast(error.message, "error");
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

  function quickFilterMenu(anchor) {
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
  function isListed(m, uid) {
    return m.uid === uid && (!m.folder || m.folder === state.folder);
  }

  function visibleMessages() {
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
  function conversations(messages) {
    if (!state.threads || state.search?.all) return messages.map((m) => [m]);
    const groups = new Map();
    for (const message of messages) {
      const key = message.thread === undefined ? `uid:${message.uid}` : String(message.thread);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(message);
    }
    return Array.from(groups.values());
  }

  function renderList() {
    const list = el("web-messages");
    list.textContent = "";
    el("web-folder-count").textContent = state.total ? String(state.total) : "";
    const shown = visibleMessages();
    state.rowGroups = conversations(shown);
    // Ticks only for rows still listed: a filter or refresh must not leave hidden mail in a bulk action.
    const listed = new Set(state.rowGroups.map((group) => group[0].uid));
    const unlisted = [...state.checked.keys()].filter((uid) => !listed.has(uid));
    for (const uid of unlisted) state.checked.delete(uid);
    for (const group of state.rowGroups) {
      const message = group[0];
      const uids = group.map((m) => m.uid);
      const row = node("div", "web-row");
      row.setAttribute("role", "option");
      row.tabIndex = -1;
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
      const open = () => {
        if (message.folder) state.folder = message.folder;
        return openMessage(message.uid, uids);
      };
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
        if (state.selected !== message.uid || !current || (message.folder && message.folder !== state.folder)) await open();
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
        const offset = state.offset + pageSize();
        const data = await api(
          `/mail/messages?folder=${encodeURIComponent(folder)}&offset=${offset}&limit=${pageSize()}`
        ).catch((error) => toast(error.message, "error"));
        if (data && folder === state.folder && !state.jumping) {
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
  const dropFolder = (event) => {
    const item = mailDrag && event.target.closest?.(".web-nav__item[data-folder]");
    return item && item.dataset.folder !== mailDrag.from ? item : null;
  };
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

  function clearChecked() {
    state.checked.clear();
    showChecked();
  }

  // Ticked rows: the reading pane says how many; the commands act on all of them.
  function showChecked() {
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
    empty.appendChild(node("div", "mt-empty__title", t("Select an item to read")));
    pane.classList.remove("is-open");
    setCommandsEnabled(false);
  }

  // Open one message, or with `threadUids` (newest first) a whole conversation.
  async function openMessage(uid, threadUids) {
    const uids = threadUids && threadUids.length > 1 ? threadUids : [uid];
    state.selected = uid;
    state.selectedUids = uids;
    let all;
    try {
      // At most five requests in flight; results keep the uid order.
      all = new Array(uids.length);
      let next = 0;
      const worker = async () => {
        while (next < uids.length) {
          const at = next++;
          all[at] = await api(`/mail/message?folder=${encodeURIComponent(state.folder)}&uid=${uids[at]}`);
        }
      };
      await Promise.all(Array.from({ length: Math.min(5, uids.length) }, worker));
    } catch (error) {
      toast(error.message, "error");
      return;
    }
    // Superseded while loading: another row was opened, or rows were ticked.
    if (state.selected !== uid || state.checked.size) return;
    let changed = false;
    for (const one of uids) {
      const listed = state.messages.find((m) => isListed(m, one));
      if (listed && !listed.seen) {
        listed.seen = true;
        changed = true;
      }
    }
    if (changed) loadFolders().catch(() => {});
    renderList();
    const pane = el("web-reading");
    clearReading();
    current = all[0];
    el("web-reading-empty").hidden = true;
    pane.classList.add("is-open");
    setCommandsEnabled(true);
    // On narrow screens the pane covers the list; CSS shows this button there.
    const close = node("button", "mt-icon-btn web-reading__close");
    close.type = "button";
    close.title = t("Back to the list");
    close.setAttribute("aria-label", t("Back to the list"));
    close.appendChild(icon("Close"));
    close.addEventListener("click", clearReading);
    pane.appendChild(close);
    // Oldest first, like reading a conversation.
    for (const data of all.slice().reverse()) pane.appendChild(renderMessage(data));
  }

  // iCalendar DATE / DATE-TIME (20261119T100000Z) in the reader's locale;
  // anything else is shown as sent. Times without Z are floating or TZID-bound.
  function icalTime(value) {
    const date = icalDate(value);
    if (!date) return value;
    if (!/T/.test(value)) return date.toLocaleDateString(LOCALE);
    return date.toLocaleString(LOCALE, { dateStyle: "medium", timeStyle: "short" });
  }

  // The same values as a Date (null when not one); like the calendar view, a
  // TZID-bound time is read as local time.
  function icalDate(value) {
    const m = /^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})(Z?))?$/.exec(value || "");
    if (!m) return null;
    const [, y, mo, d, h, mi, s, utc] = m;
    if (h === undefined) return new Date(+y, mo - 1, +d);
    return utc ? new Date(Date.UTC(+y, mo - 1, +d, +h, +mi, +s)) : new Date(+y, mo - 1, +d, +h, +mi, +s);
  }

  // The user's own events overlapping the invitation's time.
  // shortcut: only the invitation's first occurrence is checked, not its repeats.
  async function inviteConflicts(invite) {
    const start = icalDate(invite.start);
    if (!start) return [];
    const allDay = !/T/.test(invite.start);
    const end = icalDate(invite.end) || (allDay ? calAddDays(start, 1) : new Date(start.getTime() + 3600000));
    const day = (date, offset) => {
      const d = new Date(date.getTime() + offset * 86400000);
      return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
    };
    const data = await api(`/calendar/events?from=${day(start, -1)}&to=${day(end, 1)}`);
    return (data.events || []).filter((event) => {
      if (event.owner && state.address && event.owner.toLowerCase() !== state.address.toLowerCase()) return false; // shared with me
      const from = new Date(event.all_day ? `${event.start}T00:00:00` : event.start);
      const until = event.end ? new Date(event.all_day ? `${event.end}T00:00:00` : event.end) : event.all_day ? calAddDays(from, 1) : from;
      // The invitation itself, once accepted.
      if (invite.uid && event.ical_uid === invite.uid) return false;
      return from < end && until > start;
    });
  }

  // A calendar invitation: what, when, and Accept / Tentative / Decline.
  function renderInvite(data) {
    const box = node("div", "web-security web-invite");
    const query = `folder=${encodeURIComponent(data.folder)}&uid=${data.uid}`;
    const info = node("div", "web-invite__info", t("Calendar invitation"));
    box.appendChild(info);
    api(`/mail/invite?${query}`).then((invite) => {
      const at = invite.start ? ` · ${icalTime(invite.start)}` : "";
      const where = invite.location ? ` · ${invite.location}` : "";
      info.textContent = `${t("Invitation: {title}", { title: invite.summary || t("(no title)") })}${at}${where}`;
      inviteConflicts(invite).then((events) => {
        if (!events.length) return;
        const names = events.slice(0, 3).map((event) => `${event.summary || t("(no title)")} (${when(event)})`).join("; ");
        const more = events.length > 3 ? ` ${t("and {count} more", { count: events.length - 3 })}` : "";
        const notice = node("div", "web-invite__conflicts");
        notice.append(icon("Warning"), document.createTextNode(` ${t("Conflicts with: {events}", { events: names })}${more}`));
        info.after(notice);
      }).catch(() => {});
    }).catch(() => box.remove());
    for (const [partstat, label] of [["ACCEPTED", "Accept"], ["TENTATIVE", "Tentative"], ["DECLINED", "Decline"]]) {
      const button = node("button", "mt-btn", t(label));
      button.type = "button";
      button.addEventListener("click", async () => {
        try {
          await api("/mail/invite", { method: "POST", body: { folder: data.folder, uid: data.uid, partstat } });
          toast(t("Answer sent: {answer}", { answer: t(label) }));
          for (const b of box.querySelectorAll("button")) b.disabled = true;
        } catch (error) {
          toast(error.message, "error");
        }
      });
      box.appendChild(button);
    }
    return box;
  }

  function renderMessage(data) {
    const uid = data.uid;
    const reading = node("article", "web-reading");
    const header = node("header", "web-reading__header");
    const subjectRow = node("div", "web-reading__subjectrow");
    const title = node("h2", "web-reading__subject", data.subject || t("(no subject)"));
    const labels = node("span", "web-reading__labels");
    labels.dataset.uid = String(uid);
    labels.dataset.folder = data.folder || state.folder;
    labels.keywords = data.keywords || [];
    labels.append(...labelChips(labels.keywords));
    title.appendChild(labels);
    subjectRow.appendChild(title);
    const actions = node("div", "web-reading__subjectactions");
    if (/^drafts$/i.test(data.folder || "")) {
      const edit = node("button", "mt-btn", t("Edit draft"));
      edit.type = "button";
      edit.addEventListener("click", () => {
        current = data;
        openCompose("draft");
      });
      actions.appendChild(edit);
    }
    if (data.unsubscribe) {
      const unsubscribe = node("button", "mt-btn mt-btn--link", t("Unsubscribe"));
      unsubscribe.type = "button";
      unsubscribe.addEventListener("click", () => unsubscribeFrom(data.unsubscribe));
      actions.appendChild(unsubscribe);
    }
    const print = node("button", "mt-icon-btn");
    print.type = "button";
    print.title = t("Print");
    print.setAttribute("aria-label", t("Print"));
    print.appendChild(icon("Print"));
    print.addEventListener("click", () => window.print());
    actions.appendChild(print);
    subjectRow.appendChild(actions);
    header.appendChild(subjectRow);
    const senderRow = node("div", "web-reading__senderrow");
    senderRow.appendChild(node("span", "mt-avatar mt-avatar--lg", initials(data.from)));
    const sender = node("div", "web-reading__sender");
    const from = node("div", "web-reading__from", data.from);
    // The MX's own sender check (Authentication-Results): verified means DMARC passed.
    const auth = data.auth || {};
    const [kind, label] = auth.dmarc === "pass" ? ["ok", t("Verified")] : auth.dmarc === "fail" ? ["bad", t("Not verified")] : ["unknown", t("Unchecked")];
    const badge = node("span", `web-auth web-auth--${kind}`, label);
    badge.title = data.auth
      ? `SPF: ${auth.spf || "-"} · DKIM: ${auth.dkim || "-"} · DMARC: ${auth.dmarc || "-"}`
      : t("No sender check from our mail server for this message.");
    from.appendChild(badge);
    sender.appendChild(from);
    sender.appendChild(node("div", "web-reading__to", data.cc ? t("To: {to}; Cc: {cc}", { to: data.to, cc: data.cc }) : t("To: {to}", { to: data.to })));
    // The Date header in the reader's locale; an unparsable one is shown as sent.
    const sent = new Date(data.date);
    const dateLine = node("div", "web-reading__date", Number.isNaN(sent.getTime()) ? data.date : sent.toLocaleString(LOCALE, { dateStyle: "medium", timeStyle: "short" }));
    dateLine.title = data.date || "";
    sender.appendChild(dateLine);
    senderRow.appendChild(sender);
    header.appendChild(senderRow);
    reading.appendChild(header);
    // Lookalike senders: an address in the name that is not the real one, or a punycode domain.
    const named = (/[^\s<>"'()]+@[^\s<>"'()]+/.exec((data.from || "").replace(/<[^<>]*>\s*$/, "")) || [])[0];
    const address = data.from_address || "";
    const lookalikes = [];
    if (named && address && named.toLowerCase().replace(/[.,;:]+$/, "") !== address) {
      lookalikes.push(t("The sender's name shows {named}, but the message comes from {address}.", { named, address }));
    }
    const domain = address.split("@")[1] || "";
    if (/(^|\.)xn--/.test(domain)) {
      lookalikes.push(t("The sender's domain {domain} uses international characters that can imitate another domain.", { domain }));
    }
    for (const text of lookalikes) {
      const notice = node("div", "web-security web-security--warning");
      notice.append(icon("Warning"), document.createTextNode(` ${text}`));
      reading.appendChild(notice);
    }
    // First mail from someone unknown: not a contact, not trusted, never written to.
    if (!state.shared && address && !data.trusted && address !== state.address.toLowerCase() && !/^(sent|drafts)$/i.test(data.folder || "")) {
      knownSender(address).then((known) => {
        if (known !== false) return;
        const notice = node("div", "web-security");
        notice.append(icon("Info"), document.createTextNode(` ${t("First message from this sender.")}`));
        header.after(notice);
      });
    }
    const SECURITY = {
      "pgp-signed": ["Lock", "Signed with PGP. The signature is not checked here; open the message in a PGP-capable app to verify it."],
      "smime-signed": ["Certificate", "Signed with S/MIME. The signature is not checked here; your desktop mail app verifies it."],
      "pgp-encrypted": ["Lock", "Encrypted with PGP. Open it in a mail app that has your private key (for example Thunderbird)."],
      "smime-encrypted": ["Lock", "Encrypted with S/MIME. Open it in a mail app that has your certificate."],
    };
    if (SECURITY[data.security]) {
      const [iconName, text] = SECURITY[data.security];
      const notice = node("div", "web-security");
      notice.append(icon(iconName), document.createTextNode(` ${t(text)}`));
      reading.appendChild(notice);
    }

    if (data.invite) reading.appendChild(renderInvite(data));

    if (data.attachments.length) {
      const box = node("div", "web-attachments");
      for (const attachment of data.attachments) {
        const link = node("button", "web-attachment");
        link.type = "button";
        link.title = t("Download {name}", { name: attachment.name });
        link.appendChild(icon("Attach"));
        link.appendChild(node("span", "web-attachment__name", attachment.name));
        link.appendChild(node("span", "web-attachment__size", formatSize(attachment.size)));
        link.addEventListener("click", () => download(uid, attachment));
        box.appendChild(link);
        if (PREVIEW_TYPES[String(attachment.type).toLowerCase()]) {
          const show = node("button", "mt-btn mt-btn--link", t("Preview"));
          show.type = "button";
          show.addEventListener("click", () => preview(data.folder, uid, attachment));
          box.appendChild(show);
        }
      }
      if (data.attachments.length > 1) {
        const all = node("button", "mt-btn", t("Download all"));
        all.type = "button";
        all.addEventListener("click", () =>
          download(uid, { name: "attachments.zip" }, `/mail/attachments.zip?folder=${encodeURIComponent(state.folder)}&uid=${uid}`)
        );
        box.appendChild(all);
      }
      reading.appendChild(box);
    }

    const content = node("div", "web-reading__content");
    // Formatted view by default, from its own URL (a sandboxed frame with an
    // email policy: inline styles and embedded images, never scripts).
    // Remote images and other external content load only for trusted
    // senders or when the reader asks, as in Outlook.
    let remote = Boolean(data.trusted);
    const showBody = (html) => {
      content.textContent = "";
      if (html && data.html_view) {
        if (data.remote_images && !remote) {
          const bar = node("div", "web-reading__blocked");
          bar.appendChild(node("span", "", t("Images and external content in this message were blocked to protect your privacy.")));
          const load = node("button", "mt-btn mt-btn--link", t("Load images"));
          load.type = "button";
          load.addEventListener("click", () => {
            remote = true;
            showBody(true);
          });
          bar.appendChild(load);
          if (data.from_address) {
            const trust = node("button", "mt-btn mt-btn--link", t("Always trust {address}", { address: data.from_address }));
            trust.type = "button";
            trust.addEventListener("click", async () => {
              try {
                await api("/mail/trusted", { method: "POST", body: { sender: data.from_address, trusted: true } });
                data.trusted = true;
                remote = true;
                toast(t("Images from {address} will load.", { address: data.from_address }));
                showBody(true);
              } catch (error) {
                toast(error.message, "error");
              }
            });
            bar.appendChild(trust);
          }
          content.appendChild(bar);
        }
        const frame = document.createElement("iframe");
        frame.className = "web-reading__frame";
        frame.setAttribute("sandbox", "allow-popups allow-popups-to-escape-sandbox");
        frame.setAttribute("referrerpolicy", "no-referrer");
        frame.title = t("Message content");
        frame.src = data.html_view + (remote ? "&remote=1" : "");
        content.appendChild(frame);
        // A frame prints only its visible box: print the whole plain text in its place.
        if (data.text) {
          frame.classList.add("web-print-hide");
          content.appendChild(node("div", "web-reading__text web-print-only", data.text));
        }
        content.classList.add("has-frame");
      } else {
        content.classList.remove("has-frame");
        const text = node("div", "web-reading__text", data.text || t("(This message has no text.)"));
        // The formatted view is a sandboxed frame out of reach: only plain text is highlighted.
        if (state.search && data.text) highlight(text, state.search.terms);
        content.appendChild(text);
      }
      if (data.text && data.html_view) {
        const toggle = node("button", "mt-btn mt-btn--link", html ? t("Show plain text") : t("Show formatted"));
        toggle.type = "button";
        toggle.addEventListener("click", () => showBody(!html));
        content.prepend(toggle);
      }
    };
    showBody(Boolean(data.html_view));
    reading.appendChild(content);
    return reading;
  }

  function formatSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
    return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  }

  async function download(uid, attachment, path) {
    try {
      const response = await api(
        path || `/mail/attachment?folder=${encodeURIComponent(state.folder)}&uid=${uid}&index=${attachment.index}`,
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

  // Attachment types shown in the browser; the Blob type comes from here,
  // never from the message. No SVG or HTML: they can run script.
  const PREVIEW_TYPES = {
    "application/pdf": "application/pdf",
    "image/png": "image/png",
    "image/jpeg": "image/jpeg",
    "image/gif": "image/gif",
    "image/webp": "image/webp",
  };

  // A large modal with a close button; `onClose` runs however it closes.
  function viewer(title, content, onClose) {
    const backdrop = node("div", "mt-dialog-backdrop");
    const box = node("div", "mt-dialog web-viewer");
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-modal", "true");
    box.setAttribute("aria-label", title);
    const head = node("div", "mt-dialog__head");
    head.appendChild(node("h2", "mt-dialog__title", title));
    const close = node("button", "mt-icon-btn");
    close.type = "button";
    close.title = t("Close");
    close.setAttribute("aria-label", t("Close"));
    close.appendChild(icon("Close"));
    head.appendChild(close);
    const body = node("div", "mt-dialog__body web-viewer__body");
    body.appendChild(content);
    box.append(head, body);
    backdrop.appendChild(box);
    const done = () => {
      backdrop.remove();
      if (onClose) onClose();
    };
    close.addEventListener("click", done);
    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop) done();
    });
    backdrop.addEventListener("keydown", (event) => {
      if (event.key === "Escape") done();
    });
    el("web-dialog-host").appendChild(backdrop);
    close.focus();
  }

  async function preview(folder, uid, attachment) {
    const type = PREVIEW_TYPES[String(attachment.type).toLowerCase()];
    if (!type) return;
    const token = state.token;
    let url;
    try {
      const response = await api(`/mail/attachment?folder=${encodeURIComponent(folder)}&uid=${uid}&index=${attachment.index}`, { raw: true });
      const bytes = await response.arrayBuffer();
      if (state.token !== token) return; // signed out meanwhile
      url = URL.createObjectURL(new Blob([bytes], { type }));
    } catch (error) {
      toast(error.message, "error");
      return;
    }
    const view = document.createElement(type === "application/pdf" ? "iframe" : "img");
    view.className = "web-viewer__content";
    if (view.tagName === "IFRAME") view.title = attachment.name;
    else view.alt = attachment.name;
    view.src = url;
    viewer(attachment.name, view, () => URL.revokeObjectURL(url));
  }

  async function viewSource(message) {
    const token = state.token;
    try {
      const response = await api(`/mail/source?folder=${encodeURIComponent(message.folder)}&uid=${message.uid}`, { raw: true });
      const pre = node("pre", "web-viewer__source");
      pre.textContent = await response.text();
      if (state.token !== token) return; // signed out meanwhile
      viewer(t("Message source"), pre);
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function downloadEml(message) {
    const name = (message.subject || "").replace(/[\\/:*?"<>|\u0000-\u001f]/g, "").trim() || "message";
    download(message.uid, { name: `${name}.eml` }, `/mail/source?folder=${encodeURIComponent(message.folder)}&uid=${message.uid}&download=true`);
  }

  // Tasks have no link field: the note carries this fixed (untranslated)
  // line, uid then folder, which the task details turn into "Open message".
  const TASK_MAIL = /^rmail-message: (\d+) (.+)$/m;

  function createTaskFrom(message) {
    if (state.shared) return;
    const form = node("div");
    const title = node("input", "mt-input");
    title.maxLength = 250;
    title.value = (message.subject || t("(no subject)")).slice(0, 250);
    const due = node("input", "mt-input");
    due.type = "date";
    form.append(labelled(t("Title"), title), labelled(t("Due date"), due));
    dialog(t("Create task"), form, t("Create"), async () => {
      const summary = title.value.trim();
      if (!summary) return false;
      const notes = `${t("From {sender}", { sender: (message.from || "").slice(0, 500) })}\nrmail-message: ${message.uid} ${state.folder}`;
      try {
        await api("/tasks", { method: "POST", body: { summary, due: due.value || null, notes } });
        toast(t("Task created."));
      } catch (error) {
        toast(error.message, "error");
        return false;
      }
    });
    title.focus();
    title.select();
  }

  async function openLinkedMessage(uid, folder) {
    showView("mail");
    const target = findFolder(folder);
    if (!target) {
      toast(t("The folder {folder} no longer exists.", { folder }), "error");
      return;
    }
    await openFolder(target.name);
    // Someone went elsewhere meanwhile: the same uid there is another message.
    if (state.folder !== target.name || el("web-view")) return;
    // A moved or deleted message: openMessage reports that it is not found.
    openMessage(uid);
  }

  // Block: an inbox rule "From contains <address> -> Delete" ahead of the
  // others, then the message (optionally every one from the sender in this
  // folder) to Junk. Unblocking is removing that rule in Settings.
  async function blockSender(address, uid) {
    if (state.shared) return;
    // Fixed now: the user may switch folders while this waits.
    const folder = state.folder;
    let settings;
    try {
      settings = await api("/mail/settings");
    } catch (error) {
      toast(error.message, "error");
      return;
    }
    if (settings.custom_script) {
      toast(t("Your filters are a hand-written Sieve script, which blocking would replace. Add the block to the script in Settings instead."), "error");
      return;
    }
    const lower = address.toLowerCase();
    const rules = settings.rules || [];
    // An earlier block of the same address (also an old single-condition or
    // turned-off one) is replaced by the new rule at the front, not repeated.
    const isBlock = (r) => {
      const conditions = r.conditions && r.conditions.length ? r.conditions : [{ field: r.field, contains: r.contains }];
      return r.action === "delete" && conditions.length === 1 && conditions[0].field === "from" && String(conditions[0].contains).toLowerCase() === lower;
    };
    const exists = rules.some(isBlock);
    // The cap counts rules that are turned off too.
    if (!exists && rules.length >= 50) {
      toast(t("You already have 50 rules, the most allowed. Remove one in Settings first."), "error");
      return;
    }
    const box = node("div");
    box.appendChild(node("p", "", t("Mail from {address} will be deleted when it arrives, and this message moves to Junk. To unblock, remove the rule in Settings.", { address })));
    const all = node("input");
    all.type = "checkbox";
    const allRow = node("label", "web-setting");
    allRow.append(all, node("span", "", t("Also move every message from {address} in this folder to Junk", { address })));
    box.appendChild(allRow);
    dialog(t("Block sender"), box, t("Block"), async () => {
      try {
        const rule = { conditions: [{ field: "from", contains: address }], action: "delete" };
        await api("/mail/settings", { method: "PUT", body: { vacation: settings.vacation, rules: [rule, ...rules.filter((r) => !isBlock(r))], spam_to_junk: settings.spam_to_junk } });
        let uids = [uid];
        if (all.checked) {
          const found = await api(`/mail/search?folder=${encodeURIComponent(folder)}&q=${encodeURIComponent(`from:${address}`)}`);
          const same = found.messages.filter((m) => addressesOf(m.from).some((a) => a.toLowerCase() === lower)).map((m) => m.uid);
          uids = [...new Set([uid, ...same])].slice(0, 1000);
        }
        const done = t("Blocked {address}.", { address });
        if (folder.toLowerCase() === "junk") toast(done);
        else moveTo("Junk", done, uids, folder);
      } catch (error) {
        toast(error.message, "error");
        return false;
      }
    });
  }

  // List-Unsubscribe: a mailto link opens a prefilled message, an https link
  // opens in a new tab. The server never fetches either.
  function unsubscribeFrom(links) {
    if (links.mailto) {
      try {
        const url = new URL(links.mailto);
        // RFC 6068 also allows the recipients in a "to" field: mailto:?to=a@b.
        const to = [decodeURIComponent(url.pathname), url.searchParams.get("to")].filter(Boolean).join(", ");
        if (!to) throw new Error("no recipient");
        openCompose("new", { to, subject: url.searchParams.get("subject") || "unsubscribe", text: url.searchParams.get("body") || "" });
        return;
      } catch (_) {
        // A broken or empty mailto link: try the web link.
      }
    }
    let url = null;
    try {
      url = links.https ? new URL(links.https) : null;
    } catch (_) {
      url = null;
    }
    if (url && url.protocol === "https:") {
      // The sender picked the link: show where it goes and open it only when confirmed.
      const ask = node("p", "", t("Open the sender's unsubscribe page? {url}", { url: url.href }));
      ask.style.overflowWrap = "anywhere";
      dialog(t("Unsubscribe"), ask, t("Open page"), () => {
        window.open(url.href, "_blank", "noopener");
      });
    } else toast(t("This message has no usable unsubscribe link."), "error");
  }

  // Mark each occurrence of the search terms (the server's plain words and
  // phrases, matched case-insensitively) by splitting text nodes; no HTML is parsed.
  // At most this many marks: a one-letter term in a huge body would freeze the tab.
  const MAX_MARKS = 1000;
  function highlight(root, terms) {
    let left = MAX_MARKS;
    for (const term of terms || []) left = highlightOne(root, term, left);
  }

  // Returns how many marks are still allowed.
  function highlightOne(root, term, left) {
    const needle = (term || "").trim().toLowerCase();
    if (!needle || left <= 0) return left;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const texts = [];
    for (let item = walker.nextNode(); item; item = walker.nextNode()) texts.push(item);
    for (const item of texts) {
      if (left <= 0) break;
      if (item.parentNode.nodeName === "MARK") continue; // marked by an earlier term
      const value = item.nodeValue;
      const lower = value.toLowerCase();
      // Lower-casing that changes the length would misplace the marks.
      if (lower.length !== value.length) continue;
      let at = lower.indexOf(needle);
      if (at < 0) continue;
      const parts = document.createDocumentFragment();
      let from = 0;
      while (at >= 0 && left > 0) {
        parts.append(value.slice(from, at), node("mark", "", value.slice(at, at + needle.length)));
        left--;
        from = at + needle.length;
        at = lower.indexOf(needle, from);
      }
      parts.append(value.slice(from));
      item.replaceWith(parts);
    }
    return left;
  }

  // ---- commands ------------------------------------------------------------

  const MESSAGE_COMMANDS = ["delete", "archive", "more-actions", "reply", "reply-all", "forward"];

  function setCommandsEnabled(enabled) {
    // With ticked rows the bar shows bulk commands; reply and forward need one message.
    const bulk = state.checked.size > 0;
    document.querySelector(".web-commandbar").classList.toggle("is-bulk", bulk);
    el("web-bulk-count").textContent = bulk ? t("{count} selected", { count: state.checked.size }) : "";
    for (const action of MESSAGE_COMMANDS) {
      const button = document.querySelector(`.web-commandbar [data-action="${action}"]`);
      if (button) button.disabled = bulk ? ["reply", "reply-all", "forward"].includes(action) : !enabled;
    }
  }

  // A move or a delete into Trash answers with the uids in the target: Undo
  // moves them back (an expunge in Trash answers without, so no Undo).
  async function act(path, body, done, undoable = true) {
    try {
      const result = await api(path, { method: "POST", body });
      const back = undoable && result && result.to && result.uids && result.uids.length
        ? () => act("/mail/move", { folder: result.to, uids: result.uids, to: body.folder }, t("Undone."), false)
        : null;
      if (done) toast(done, null, back);
      state.selected = null;
      state.selectedUids = [];
      state.checked.clear();
      clearReading();
      await Promise.all([state.search ? runSearch() : loadMessages(), loadFolders()]);
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function selection() {
    if (state.checked.size) return [...state.checked.values()].flat();
    if (state.selected === null) return [];
    return state.selectedUids.length ? state.selectedUids : [state.selected];
  }

  async function copyInto(to, uids = selection()) {
    try {
      await api("/mail/copy", { method: "POST", body: { folder: state.folder, uids, to } });
      toast(t("Copied to {folder}.", { folder: folderLabel(to) }));
      loadFolders().catch(() => {});
      return true;
    } catch (error) {
      toast(error.message, "error");
      return false;
    }
  }

  // Every other folder as menu entries, with a filter box once there are many.
  function folderChoices(run) {
    const folders = state.folders.filter((f) => f.name !== state.folder);
    const parts = [];
    const list = node("div", "web-submenu__list");
    list.setAttribute("role", "none"); // a scroll box only: the choices belong to the menu
    const buttons = folders.map((folder) => {
      const choice = node("button", "mt-flyout__item", folderLabel(folder.name));
      choice.type = "button";
      choice.setAttribute("role", "menuitem");
      choice.dataset.name = folderLabel(folder.name).toLowerCase();
      choice.prepend(folderIcon(folder.name));
      choice.addEventListener("click", () => {
        closeMenus();
        run(folder.name);
      });
      list.appendChild(choice);
      return choice;
    });
    if (folders.length > 8) {
      const filter = node("input", "mt-input web-submenu__filter");
      filter.type = "search";
      filter.placeholder = t("Find a folder");
      filter.setAttribute("aria-label", t("Find a folder"));
      filter.addEventListener("input", () => {
        const query = filter.value.trim().toLowerCase();
        for (const choice of buttons) choice.hidden = Boolean(query) && !choice.dataset.name.includes(query);
      });
      // Enter takes the first folder still shown.
      filter.addEventListener("keydown", (event) => {
        if (event.key === "Enter") buttons.find((b) => !b.hidden)?.click();
      });
      parts.push(filter);
    }
    if (!folders.length) list.appendChild(node("div", "mt-flyout__item", t("No other folders")));
    parts.push(list);
    return parts;
  }

  // "Move to folder ›" / "Copy to folder ›": a side menu with every folder
  // (a filter box once there are many), instead of one menu line per folder.
  function folderSubmenu(menu, label, run, choices = folderChoices) {
    const item = node("button", "mt-flyout__item web-submenu__item", label);
    item.type = "button";
    item.setAttribute("aria-haspopup", "menu");
    item.setAttribute("aria-expanded", "false");
    item.appendChild(icon("ChevronRightSmall"));
    const open = () => {
      if (item.getAttribute("aria-expanded") === "true") return;
      menu.querySelector(".web-submenu")?.remove();
      menu.querySelectorAll(".web-submenu__item").forEach((other) => other.setAttribute("aria-expanded", "false"));
      item.setAttribute("aria-expanded", "true");
      const sub = node("div", "mt-flyout mt-flyout--context web-submenu");
      sub.setAttribute("role", "menu");
      sub.append(...choices(run));
      // ArrowLeft (outside the filter box) closes the side menu, back to its entry.
      sub.addEventListener("keydown", (event) => {
        if (event.key !== "ArrowLeft" || event.target.matches("input")) return;
        sub.remove();
        item.setAttribute("aria-expanded", "false");
        item.focus();
      });
      menu.appendChild(sub);
      // Beside the entry; to the left or higher up when it would leave the window.
      const menuBox = menu.getBoundingClientRect();
      const itemBox = item.getBoundingClientRect();
      sub.style.top = `${itemBox.top - menuBox.top - 6}px`;
      const subBox = sub.getBoundingClientRect();
      if (subBox.right > window.innerWidth - 8) sub.classList.add("is-left");
      const below = subBox.bottom - (window.innerHeight - 8);
      if (below > 0) sub.style.top = `${Math.max(-menuBox.top + 8, parseFloat(sub.style.top) - below)}px`;
      sub.querySelector("input, button")?.focus({ preventScroll: true });
    };
    item.addEventListener("mouseenter", open);
    item.addEventListener("click", open);
    item.addEventListener("keydown", (event) => {
      if (event.key === "ArrowRight") open();
    });
    return item;
  }

  // The toolbar's "Move to": the folder list as a menu under the button.
  function moveToFolder(anchor) {
    const open = el("web-more-menu");
    closeMenus();
    if (open && open.dataset.owner === "move-to") return; // second click closes it
    const menu = node("div", "mt-flyout mt-flyout--context web-folder-menu");
    menu.id = "web-more-menu";
    menu.dataset.owner = "move-to";
    menu.setAttribute("role", "menu");
    menu.append(...folderChoices((to) => moveTo(to, t("Moved to {folder}.", { folder: folderLabel(to) }))));
    // Esc closes it (the page's handler); keep focus on the button, not the page.
    menu.addEventListener("keydown", (event) => {
      if (event.key === "Escape") anchor.focus();
    });
    placeMenu(menu, anchor, null, 240);
    menu.querySelector("input, button")?.focus({ preventScroll: true });
  }

  function moveTo(target, done, uids = selection(), folder = state.folder) {
    if (!findFolder(target)) {
      toast(t("There is no {folder} folder.", { folder: folderLabel(target) }), "error");
      return;
    }
    act("/mail/move", { folder, uids, to: findFolder(target).name }, done);
  }

  // `target`: the folder and messages, taken when the command is given, so a
  // selection that changes while the request runs is not touched.
  async function setFlag(flag, on, target = { folder: state.folder, uids: selection() }) {
    const { folder, uids } = target;
    try {
      await api("/mail/flags", {
        method: "POST",
        body: { folder, uids, add: on ? [flag] : [], remove: on ? [] : [flag] },
      });
      const keyword = !flag.startsWith("\\");
      const changed = new Set(uids);
      const ours = (m) => changed.has(m.uid) && (m.folder || state.folder) === folder;
      if (state.search) {
        // Keep the results on screen: update the rows in place.
        const key = flag === "\\Seen" ? "seen" : "flagged";
        for (const m of state.messages.filter(ours)) {
          if (!keyword) m[key] = on;
          else m.keywords = (m.keywords || []).filter((k) => k.toLowerCase() !== flag.toLowerCase()).concat(on ? [flag] : []);
        }
        renderList();
        await loadFolders();
      } else {
        // Pinning reorders the folder: reload from its first page.
        if (keyword && state.folder === folder) state.offset = 0;
        await Promise.all([loadMessages(), loadFolders()]);
      }
      // Each changed message open in the reading pane (a conversation shows several)
      // updates its own labels: it may not be on the page just reloaded.
      if (!keyword) return;
      for (const labels of document.querySelectorAll(".web-reading__labels")) {
        if (labels.dataset.folder !== folder || !changed.has(Number(labels.dataset.uid))) continue;
        labels.keywords = labels.keywords.filter((k) => k.toLowerCase() !== flag.toLowerCase()).concat(on ? [flag] : []);
        labels.replaceChildren(...labelChips(labels.keywords));
      }
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function closeMenus() {
    el("web-launcher").hidden = true;
    const menu = el("web-more-menu");
    if (menu) menu.remove();
  }

  // A menu opened from a button (anchor) or by right-click (at = {x, y}).
  function placeMenu(menu, anchor, at, width) {
    menu.style.position = "fixed";
    if (at) {
      menu.style.top = `${Math.min(at.y, window.innerHeight - 40)}px`;
      menu.style.left = `${Math.max(8, Math.min(at.x, window.innerWidth - width - 8))}px`;
    } else {
      const rect = anchor.getBoundingClientRect();
      menu.style.top = `${rect.bottom + 4}px`;
      menu.style.left = `${Math.max(8, rect.right - width)}px`;
    }
    document.body.appendChild(menu);
    // Keep a long menu (many "Move to" entries) on screen.
    const overflow = menu.getBoundingClientRect().bottom - window.innerHeight + 8;
    if (overflow > 0) menu.style.top = `${Math.max(8, parseFloat(menu.style.top) - overflow)}px`;
  }

  // The account button opens a menu; signing out is one of its entries.
  function accountMenu(anchor) {
    const open = el("web-more-menu");
    closeMenus();
    if (open && open.dataset.owner === "account") return; // second click closes it
    const menu = node("div", "mt-flyout mt-flyout--context");
    menu.id = "web-more-menu";
    menu.dataset.owner = "account";
    const name = el("web-me-name").textContent;
    menu.appendChild(node("div", "mt-flyout__item web-account__who", name));
    if (state.address && state.address !== name) {
      menu.appendChild(node("div", "mt-flyout__item web-account__address", state.address));
    }
    for (const [label, run] of [[t("Settings"), () => openSettings()], [t("Sign out"), () => signOut(true)]]) {
      const item = node("button", "mt-flyout__item", label);
      item.type = "button";
      item.addEventListener("click", () => {
        closeMenus();
        run();
      });
      menu.appendChild(item);
    }
    placeMenu(menu, anchor, null, 240);
  }

  function moreMenu(anchor, at) {
    closeMenus();
    const bulk = state.checked.size > 0;
    const message = bulk ? null : state.messages.find((m) => isListed(m, state.selected));
    if (!bulk && !message) return;
    const menu = node("div", "mt-flyout mt-flyout--context");
    menu.id = "web-more-menu";
    const entries = [];
    if (at && bulk) entries.push([t("Delete"), () => act("/mail/delete", { folder: state.folder, uids: selection() }, t("Deleted."))]);
    if (at && !bulk) {
      entries.push(
        [t("Reply"), () => openCompose("reply")],
        [t("Reply all"), () => openCompose("reply-all")],
        [t("Forward"), () => openCompose("forward")],
        [t("Delete"), () => act("/mail/delete", { folder: state.folder, uids: selection() }, t("Deleted."))],
      );
    }
    if (bulk) {
      entries.push(
        [t("Mark as read"), () => setFlag("\\Seen", true)],
        [t("Mark as unread"), () => setFlag("\\Seen", false)],
        [t("Flag"), () => setFlag("\\Flagged", true)],
        [t("Clear flag"), () => setFlag("\\Flagged", false)],
        [t("Pin"), () => setFlag(PINNED, true)],
        [t("Unpin"), () => setFlag(PINNED, false)],
      );
    } else {
      const pinned = hasKeyword(message, PINNED);
      entries.push(
        [t(message.seen ? "Mark as unread" : "Mark as read"), () => setFlag("\\Seen", !message.seen)],
        [t(message.flagged ? "Clear flag" : "Flag"), () => setFlag("\\Flagged", !message.flagged)],
        [t(pinned ? "Unpin" : "Pin"), () => setFlag(PINNED, !pinned)],
      );
    }
    entries.push(
      [t(state.folder.toLowerCase() === "junk" ? "Not junk" : "Move to Junk"), () =>
        state.folder.toLowerCase() === "junk" ? moveTo("INBOX", t("Moved to Inbox.")) : moveTo("Junk", t("Moved to Junk."))],
    );
    // The server parses From (quoted names, comments); a regex here could pick a decoy address.
    const parsed = !bulk && current && current.uid === message.uid ? current.from_address || "" : "";
    const sender = parsed.includes("@") ? parsed : "";
    // A shared mailbox is read-only: no rules, blocks or tasks built from it.
    if (sender && !state.shared) {
      entries.push([t("Create rule…"), () => openSettings({ conditions: [{ field: "from", contains: sender }], action: "move" })]);
      if (sender.toLowerCase() !== state.address.toLowerCase()) entries.push([t("Block sender"), () => blockSender(sender, message.uid)]);
    }
    if (!bulk && !state.shared) entries.push([t("Create task…"), () => createTaskFrom(message)]);
    // The message open in the reading pane (a right-clicked row is opened first).
    const open = !bulk && current && current.uid === message.uid ? current : null;
    if (open) {
      entries.push(
        [t("Print"), () => window.print()],
        [t("View source"), () => viewSource(open)],
        [t("Download (.eml)"), () => downloadEml(open)],
      );
    }
    for (const [label, run] of entries) {
      const item = node("button", "mt-flyout__item", label);
      item.type = "button";
      item.addEventListener("click", () => {
        closeMenus();
        run();
      });
      // Hovering a plain entry closes an open folder submenu.
      item.addEventListener("mouseenter", () => {
        menu.querySelector(".web-submenu")?.remove();
        menu.querySelectorAll(".web-submenu__item").forEach((other) => other.setAttribute("aria-expanded", "false"));
      });
      menu.appendChild(item);
    }
    menu.appendChild(node("div", "mt-flyout__sep"));
    menu.appendChild(folderSubmenu(menu, t("Label"), null, labelChoices));
    menu.appendChild(folderSubmenu(menu, t("Move to folder"), (to) => moveTo(to, t("Moved to {folder}.", { folder: folderLabel(to) }))));
    menu.appendChild(folderSubmenu(menu, t("Copy to folder"), (to) => copyInto(to)));
    placeMenu(menu, anchor, at, 220);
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
    const bulkActions = {
      "move-to": () => moveToFolder(target),
      "mark-read": () => setFlag("\\Seen", true),
      "mark-unread": () => setFlag("\\Seen", false),
      flag: () => setFlag("\\Flagged", true),
      "clear-selection": clearChecked,
    };
    if (bulkActions[action]) {
      if (action !== "move-to") closeMenus(); // that one toggles its own menu
      bulkActions[action]();
      return;
    }
    if (action === "list-options") {
      folderMenu(target);
      return;
    }
    if (action === "search-scope") {
      scopeMenu(target);
      return;
    }
    if (action === "search-advanced") {
      advancedSearch(target);
      return;
    }
    if (action === "quick-filter") {
      quickFilterMenu(target);
      return;
    }
    if (action === "me") {
      accountMenu(target);
      return;
    }
    closeMenus();
    if (action === "compose") openCompose("new");
    else if (action === "reply" || action === "reply-all" || action === "forward") openCompose(action);
    else if (action === "delete") act("/mail/delete", { folder: state.folder, uids: selection() }, t("Deleted."));
    else if (action === "archive") moveTo("Archive", t("Archived."));
    else if (action === "settings") openSettings();
    else if (action === "new-folder") newFolder();
    else if (action === "clear-search") {
      el("web-search").value = "";
      el("web-search-clear").hidden = true;
      if (!endSearch()) renderList();
    } else if (action === "calendar") openCalendar();
    else if (action === "people") openPeople();
    else if (action === "tasks") openTasks();
    else if (action === "unavailable") toast(target.dataset.feature ? t("{app} is not available yet.", { app: t(target.dataset.feature) }) : t("This app is not available yet."));
    else toast(t("This is not available yet."));
  });

  el("web-search").addEventListener("input", () => {
    el("web-search-clear").hidden = !el("web-search").value;
    if (!el("web-search").value) {
      if (!endSearch()) loadMessages();
    } else renderList();
  });
  // Typing filters the list; Enter searches on the server (headers and text)
  // in this folder or, picked in the box, in all folders.
  el("web-search").addEventListener("keydown", (event) => {
    if (event.key === "Enter" && el("web-search").value.trim()) runSearch();
  });
  // Where Enter searches, picked from a menu like the others on the page.
  const SEARCH_SCOPES = [["folder", t("This folder")], ["all", t("All folders")]];
  function scopeMenu(anchor) {
    const open = el("web-more-menu");
    closeMenus();
    if (open && open.dataset.owner === "scope") return; // second click closes it
    const menu = node("div", "mt-flyout mt-flyout--context web-scope-menu");
    menu.id = "web-more-menu";
    menu.dataset.owner = "scope";
    menu.setAttribute("role", "menu");
    for (const [scope, label] of SEARCH_SCOPES) {
      const current = anchor.dataset.scope === scope;
      const item = node("button", "mt-flyout__item", label);
      item.type = "button";
      item.setAttribute("role", "menuitemradio");
      item.setAttribute("aria-checked", String(current));
      item.prepend(current ? icon("CheckMark") : node("span", "icon"));
      item.addEventListener("click", () => {
        closeMenus();
        anchor.dataset.scope = scope;
        el("web-search-scope-label").textContent = label;
        if (el("web-search").value.trim()) runSearch();
        el("web-search").focus();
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
    // Esc closes it (the page's handler); keep focus on the scope button, not the page.
    menu.addEventListener("keydown", (event) => {
      if (event.key === "Escape") anchor.focus();
    });
    placeMenu(menu, anchor, null, 160);
    menu.querySelector('[aria-checked="true"]').focus();
  }

  async function runSearch() {
    const q = el("web-search").value.trim();
    if (!q) return;
    const all = el("web-search-scope").dataset.scope === "all";
    if (!state.search) state.searchHome = state.folder;
    // Back to the folder the search started in (an all-folder result may have moved it).
    if (!all) state.folder = state.searchHome;
    try {
      const where = all ? "all=true" : `folder=${encodeURIComponent(state.folder)}`;
      const data = await api(`/mail/search?${where}&q=${encodeURIComponent(q)}`);
      state.search = { q, all, terms: data.terms || [] };
      state.messages = data.messages;
      state.total = data.total;
      state.offset = 0;
      state.selected = null;
      state.selectedUids = [];
      state.checked.clear();
      clearReading();
      el("web-messages").classList.toggle("is-search-all", all);
      el("web-folder-title").textContent = all ? t("All folders") : folderLabel(state.folder);
      renderList();
      const stopped = data.truncated ? t(" (search stopped early: too much mail)") : "";
      el("web-folder-count").textContent = t(all ? "{count} found in all folders" : "{count} found", { count: data.total }) + stopped;
      if (!state.shared) otherResults(state.search.terms);
    } catch (error) {
      toast(error.message, "error");
    }
  }

  // The advanced search panel: builds the operator query, puts it in the box and runs it.
  function advancedSearch(anchor) {
    const open = el("web-more-menu");
    closeMenus();
    if (open && open.dataset.owner === "advanced") return; // second click closes it
    const form = node("form", "mt-flyout mt-flyout--context web-advsearch");
    form.id = "web-more-menu";
    form.dataset.owner = "advanced";
    form.setAttribute("role", "dialog");
    form.setAttribute("aria-label", t("Advanced search"));
    const field = (label, type) => {
      const input = node("input", type === "checkbox" ? "" : "mt-input");
      input.type = type;
      const row = node("label", type === "checkbox" ? "web-advsearch__check" : "web-advsearch__row");
      if (type === "checkbox") row.append(input, node("span", "", label));
      else row.append(node("span", "", label), input);
      form.appendChild(row);
      return input;
    };
    const from = field(t("From"), "text");
    const to = field(t("To"), "text");
    const subject = field(t("Subject"), "text");
    const words = field(t("Has words"), "text");
    const after = field(t("Date from"), "date");
    const before = field(t("Date to"), "date");
    const attachment = field(t("Has attachment"), "checkbox");
    const unread = field(t("Unread only"), "checkbox");
    const flagged = field(t("Flagged only"), "checkbox");
    const scope = node("select", "mt-input");
    for (const [value, label] of SEARCH_SCOPES) scope.appendChild(Object.assign(node("option", "", label), { value }));
    scope.value = el("web-search-scope").dataset.scope;
    const scopeRow = node("label", "web-advsearch__row");
    scopeRow.append(node("span", "", t("Search in:")), scope);
    form.appendChild(scopeRow);
    form.appendChild(node("p", "web-advsearch__hint", t("Or type operators in the box: from: to: subject: body: has:attachment is:unread is:flagged after: before: (YYYY-MM-DD) and \"phrases\". Dates are the day the mail arrived. Text attachments are searched too, PDFs are not.")));
    const go = node("button", "mt-btn mt-btn--primary", t("Search"));
    go.type = "submit";
    form.appendChild(go);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const quote = (value) => (/\s/.test(value) ? `"${value.replace(/"/g, "")}"` : value.replace(/"/g, ""));
      const parts = [];
      for (const [key, input] of [["from", from], ["to", to], ["subject", subject]]) {
        if (input.value.trim()) parts.push(`${key}:${quote(input.value.trim())}`);
      }
      if (words.value.trim()) parts.push(words.value.trim());
      if (after.value) parts.push(`after:${after.value}`);
      // "Date to" includes that day; before: does not.
      if (before.value) parts.push(`before:${new Date(Date.parse(`${before.value}T00:00:00Z`) + 86400000).toISOString().slice(0, 10)}`);
      if (attachment.checked) parts.push("has:attachment");
      if (unread.checked) parts.push("is:unread");
      if (flagged.checked) parts.push("is:flagged");
      if (!parts.length) return;
      closeMenus();
      const box = el("web-search-scope");
      box.dataset.scope = scope.value;
      el("web-search-scope-label").textContent = SEARCH_SCOPES.find(([value]) => value === scope.value)[1];
      el("web-search").value = parts.join(" ");
      el("web-search-clear").hidden = false;
      runSearch();
    });
    anchor.setAttribute("aria-expanded", "true");
    const observer = new MutationObserver(() => {
      if (!form.isConnected) {
        anchor.setAttribute("aria-expanded", "false");
        observer.disconnect();
      }
    });
    observer.observe(document.body, { childList: true });
    placeMenu(form, anchor.closest(".web-search"), null, 340);
    from.focus();
  }

  // Contacts, events and tasks with every plain search word, a few of each
  // above the mail results; each opens its app.
  const OTHER_RESULTS = 5;
  let otherLoad = 0;
  async function otherResults(terms) {
    const box = el("web-other");
    const load = ++otherLoad;
    box.hidden = true;
    box.textContent = "";
    if (!terms.length) return;
    const session = state.token;
    const day =(offset) => new Date(Date.now() + offset * 86400000).toISOString().slice(0, 10);
    const [contacts, events, tasks] = await Promise.all([
      contactsCache.length ? contactsCache : loadContacts().catch(() => []),
      api(`/calendar/events?from=${day(-90)}&to=${day(365)}`).then((data) => data.events || []).catch(() => []),
      api("/tasks").then((data) => data.tasks || []).catch(() => []),
    ]);
    // A newer search, the search ended, or another session (sign-out) since.
    if (load !== otherLoad || !state.search || state.token !== session) return;
    const matches = (...texts) => {
      const text = texts.filter(Boolean).join(" ").toLowerCase();
      return terms.every((term) => text.includes(term));
    };
    const when = (e) => (e.all_day ? new Date(`${e.start.slice(0, 10)}T00:00:00`) : new Date(e.start));
    const seen = new Set();
    const groups = [
      [t("Contacts"), "Contact", contacts.filter((c) => matches(ctName(c), c.email, ...(c.emails || []).map((e) => e.value))),
        (c) => [ctName(c), c.email || ""],
        (c) => { ctState.selected = c.uid; openPeople(); }],
      // A repeating event is listed once, at its first occurrence in the range.
      [t("Events"), "Calendar", events.filter((e) => matches(e.summary, e.location)).sort((a, b) => when(a) - when(b)).filter((e) => !seen.has(e.uid) && seen.add(e.uid)),
        (e) => [e.summary || t("(no title)"), [when(e).toLocaleDateString(LOCALE), e.location].filter(Boolean).join(" · ")],
        (e) => {
          // That day in day view, with nothing filtering it out (the saved view is kept).
          if (!calState.date) calState.sideClosed = calOpt("side", "open") === "closed";
          calState.date = calDay(when(e));
          calState.mini = calState.date;
          calState.view = "day";
          calState.scroll = undefined;
          calState.search = "";
          calState.hidden.delete(e.owner);
          openCalendar();
        }],
      [t("Tasks"), "CheckList", tasks.filter((task) => matches(task.summary)),
        (task) => [task.summary, task.due || ""],
        (task) => { tdState.list = task.completed ? "completed" : "all"; tdState.q = ""; tdState.selected = task.uid; openTasks(); }],
    ];
    for (const [title, iconName, items, describe, openItem] of groups) {
      if (!items.length) continue;
      box.appendChild(node("h2", "web-other__title", title));
      for (const item of items.slice(0, OTHER_RESULTS)) {
        const [name, detail] = describe(item);
        const row = node("button", "web-other__item");
        row.type = "button";
        row.append(icon(iconName), node("span", "web-other__name", name), node("span", "web-other__detail", detail));
        row.addEventListener("click", () => openItem(item));
        box.appendChild(row);
      }
    }
    box.hidden = !box.childNodes.length;
  }

  // Leave a server search: back to the folder it started from.
  function endSearch() {
    if (!state.search) return false;
    openFolder(state.searchHome);
    return true;
  }

  el("web-thread-toggle").addEventListener("click", () => {
    state.threads = !state.threads;
    localSetting("rmail.web.threads", state.threads ? "1" : "0");
    el("web-thread-toggle").setAttribute("aria-pressed", String(state.threads));
    openFolder(state.folder);
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeMenus();
    if (event.target.closest("input, textarea, [contenteditable]") || el("web-view")) return;
    if (event.key === "Delete" && selection().length && !el("web-settings") && !el("web-compose") && !document.querySelector(".mt-dialog-backdrop")) {
      act("/mail/delete", { folder: state.folder, uids: selection() }, t("Deleted."));
    }
  });

  // Ctrl+A ticks every listed conversation; Esc clears the ticks.
  document.addEventListener("keydown", (event) => {
    if (!state.token || event.target.closest("input, textarea, select, [contenteditable]") || el("web-compose") || el("web-settings") || el("web-view")) return;
    if (document.querySelector(".mt-dialog-backdrop, #web-more-menu")) return;
    if (event.key === "Escape" && state.checked.size) {
      clearChecked();
    } else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "a" && state.rowGroups.length && !state.search?.all) {
      event.preventDefault();
      for (const group of state.rowGroups) state.checked.set(group[0].uid, group.map((m) => m.uid));
      showChecked();
    }
  });

  // ---- resizable panes -------------------------------------------------------

  // Drag a handle (or arrow keys on it) to resize the pane before it; each
  // width is kept per browser. CSS variables, so narrow layouts ignore them.
  const PANES = { nav: ["--nav-width", 160, 400], list: ["--list-width", 280, 900] };
  for (const handle of document.querySelectorAll(".web-splitter")) {
    const key = `rmail.web.pane.${handle.dataset.pane}`;
    const [variable, min, max] = PANES[handle.dataset.pane];
    const pane = handle.previousElementSibling;
    const main = handle.parentElement;
    handle.setAttribute("aria-valuemin", String(min));
    handle.setAttribute("aria-valuemax", String(max));
    const width = () => Math.round(pane.getBoundingClientRect().width);
    const set = (value, save) => {
      const px = Math.round(Math.max(min, Math.min(max, main.clientWidth / 2 || max, value)));
      main.style.setProperty(variable, `${px}px`);
      handle.setAttribute("aria-valuenow", String(px));
      if (save) localSetting(key, String(px));
    };
    const saved = Number(localSetting(key));
    if (saved) set(saved);
    else handle.setAttribute("aria-valuenow", String(width()));
    handle.addEventListener("pointerdown", (event) => {
      event.preventDefault();
      handle.setPointerCapture(event.pointerId);
      const from = event.clientX - width();
      const move = (e) => set(e.clientX - from);
      const end = () => {
        handle.removeEventListener("pointermove", move);
        handle.removeEventListener("pointerup", end);
        handle.removeEventListener("pointercancel", end);
        set(width(), true);
      };
      handle.addEventListener("pointermove", move);
      handle.addEventListener("pointerup", end);
      handle.addEventListener("pointercancel", end);
    });
    handle.addEventListener("keydown", (event) => {
      const step = { ArrowLeft: -16, ArrowRight: 16 }[event.key];
      if (!step) return;
      event.preventDefault();
      set(width() + step, true);
    });
  }

  // ---- compose -------------------------------------------------------------

  // The compose pane docks right: its left edge drags (or arrow keys) to resize.
  function composeResizer(pane) {
    const key = "rmail.web.pane.compose";
    const handle = node("div", "web-compose__resize");
    handle.tabIndex = 0;
    handle.setAttribute("role", "separator");
    handle.setAttribute("aria-orientation", "vertical");
    handle.setAttribute("aria-label", t("Resize compose pane"));
    const width = () => Math.round(pane.getBoundingClientRect().width);
    const set = (value, save) => {
      const px = Math.round(Math.max(420, Math.min(window.innerWidth - 120, value)));
      pane.style.setProperty("--compose-width", `${px}px`);
      handle.setAttribute("aria-valuenow", String(px));
      if (save) localSetting(key, String(px));
    };
    const saved = Number(localSetting(key));
    if (saved) set(saved);
    handle.addEventListener("pointerdown", (event) => {
      event.preventDefault();
      handle.setPointerCapture(event.pointerId);
      const move = (e) => set(window.innerWidth - e.clientX);
      const end = () => {
        handle.removeEventListener("pointermove", move);
        handle.removeEventListener("pointerup", end);
        handle.removeEventListener("pointercancel", end);
        set(width(), true);
      };
      handle.addEventListener("pointermove", move);
      handle.addEventListener("pointerup", end);
      handle.addEventListener("pointercancel", end);
    });
    handle.addEventListener("keydown", (event) => {
      const step = { ArrowLeft: 16, ArrowRight: -16 }[event.key];
      if (!step) return;
      event.preventDefault();
      set(width() + step, true);
    });
    return handle;
  }

  let current = null; // the message open in the reading pane

  // Display names may be quoted and hold commas ("Doe, Jane" <j@x>).
  function addressesOf(value) {
    return ((value || "").match(/(?:"[^"]*"|[^,;])+/g) || [])
      .map((part) => {
        const match = part.match(/<([^>]+)>/);
        return (match ? match[1] : part).trim();
      })
      .filter(Boolean);
  }

  function quote(message) {
    const lines = (message.text || "").split(/\r?\n/).map((line) => `> ${line}`);
    return `\n\n${t("On {date}, {from} wrote:", { date: message.date, from: message.from })}\n${lines.join("\n")}`;
  }

  function prefixed(prefix, subject) {
    const clean = subject || "";
    return clean.toLowerCase().startsWith(prefix.toLowerCase()) ? clean : `${prefix} ${clean}`;
  }

  // ---- rich text: the allowlist the server applies too (sanitize_html) ------

  const HTML_TAGS = new Set(["a", "b", "strong", "i", "em", "u", "s", "strike", "br", "p", "div", "span", "blockquote", "ul", "ol", "li", "pre", "code", "hr", "h1", "h2", "h3", "h4", "img", "table", "thead", "tbody", "tr", "td", "th", "sub", "sup"]);
  const HTML_DROP = new Set(["script", "style", "head", "title", "iframe", "object", "embed", "noscript", "template", "textarea", "select", "svg", "math", "xmp", "noembed", "noframes", "plaintext"]);
  const URL_OK = /^(https?:\/\/|mailto:)/i;
  const IMAGE_OK = /^(cid:|data:image\/(png|jpeg|gif|webp);base64,)/i;
  // Base64 grows attachments by ~37 %; the server takes 35 MB of files.
  const MAX_ATTACH_BYTES = 35 * 1024 * 1024;

  function keptAttribute(tag, name, value) {
    if (tag === "a" && name === "href") return URL_OK.test(value);
    if (tag === "img" && name === "src") return IMAGE_OK.test(value);
    if (tag === "img" && name === "alt") return true;
    const number = (tag === "img" && (name === "width" || name === "height")) || ((tag === "td" || tag === "th") && (name === "colspan" || name === "rowspan"));
    return number && /^\d{1,4}$/.test(value);
  }

  // Untrusted HTML (a quoted original, a draft, a paste) as a fragment of
  // allowlisted elements built here; no markup string is ever parsed into the page.
  function sanitizeHtml(html) {
    const source = new DOMParser().parseFromString(html, "text/html");
    const out = document.createDocumentFragment();
    const copy = (from, to) => {
      for (const child of from.childNodes) {
        if (child.nodeType === Node.TEXT_NODE) {
          to.appendChild(document.createTextNode(child.data));
          continue;
        }
        if (child.nodeType !== Node.ELEMENT_NODE || HTML_DROP.has(child.localName)) continue;
        const tag = child.localName;
        if (!HTML_TAGS.has(tag) || child.namespaceURI !== "http://www.w3.org/1999/xhtml") {
          copy(child, to);
          continue;
        }
        const element = document.createElement(tag);
        for (const attribute of child.attributes) {
          const value = attribute.value.trim();
          if (keptAttribute(tag, attribute.name, value)) element.setAttribute(attribute.name, value);
        }
        if (tag === "img" && !element.hasAttribute("src")) continue; // a remote image: dropped
        if (tag === "a") element.rel = "noopener noreferrer";
        copy(child, element);
        to.appendChild(element);
      }
    };
    copy(source.body, out);
    return out;
  }

  // Plain text as editor content: one text node per line.
  function textFragment(text) {
    const out = document.createDocumentFragment();
    (text || "").split(/\r?\n/).forEach((line, index) => {
      if (index) out.appendChild(document.createElement("br"));
      if (line) out.appendChild(document.createTextNode(line));
    });
    return out;
  }

  // The plain-text part of the editor's content: lists as "-" / "1.",
  // quotes as "> ", links with their address.
  function editorText(root) {
    const block = (text) => `\n${text.replace(/^\n+|\n+$/g, "")}\n`;
    const walk = (parent) => [...parent.childNodes].map((child) => {
      if (child.nodeType === Node.TEXT_NODE) return child.data.replace(/[ \t\r\n]+/g, " ");
      if (child.nodeType !== Node.ELEMENT_NODE) return "";
      const tag = child.localName;
      const inner = walk(child);
      if (tag === "br") return "\n";
      if (tag === "hr") return "\n----\n";
      if (tag === "li") {
        const parent = child.parentElement;
        const number = [...parent.children].filter((c) => c.localName === "li").indexOf(child) + 1;
        return `${parent.localName === "ol" ? `${number}.` : "-"} ${inner.trim()}\n`;
      }
      if (tag === "blockquote") return block(inner.trim().split("\n").map((line) => `> ${line}`).join("\n"));
      if (tag === "a") {
        const href = child.getAttribute("href") || "";
        return href && !href.startsWith("mailto:") && href !== inner.trim() ? `${inner} <${href}>` : inner;
      }
      if (tag === "td" || tag === "th") return `${inner} `;
      if (/^(p|div|ul|ol|pre|h[1-4]|table|tr)$/.test(tag)) return block(inner);
      return inner;
    }).join("");
    return walk(root).replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").replace(/^\n+|\s+$/g, "");
  }

  // "Name <a@b>, c@d" (display names may be quoted and hold commas).
  function splitRecipients(value) {
    return ((value || "").match(/(?:"[^"]*"|[^,;])+/g) || []).map((part) => {
      const match = /^(.*?)<([^<>]+)>\s*$/.exec(part.trim());
      const address = (match ? match[2] : part).trim();
      const name = match ? match[1].trim().replace(/^"|"$/g, "") : "";
      return { name, address };
    }).filter((r) => r.address.includes("@"));
  }

  // Whether `address` is a contact or someone the user wrote to; null when
  // that cannot be told (a failed load shows no "first message" banner).
  // shortcut: "wrote to" is the To of the newest 200 Sent messages (as for
  // suggestions); a bounded server lookup would cover all of Sent.
  let knownSenders = null;
  function knownSender(address) {
    if (!knownSenders) {
      knownSenders = Promise.all([api("/contacts"), api("/mail/messages?folder=Sent&limit=200")])
        .then(([contacts, sent]) => {
          const known = new Set();
          for (const c of contacts.contacts || []) {
            for (const a of [c.email, ...(c.emails || []).map((e) => e.value)]) if (a) known.add(a.toLowerCase());
          }
          for (const m of sent.messages || []) for (const r of splitRecipients(m.to)) known.add(r.address.toLowerCase());
          return known;
        })
        .catch(() => {
          knownSenders = null;
          return null;
        });
    }
    return knownSenders.then((known) => (known ? known.has(address) : null));
  }

  // Suggestions: contacts, then people the user wrote to recently (the To of
  // the newest Sent mail, read once per sign-in).
  let recentRecipients = null;
  async function recipientCandidates() {
    if (!recentRecipients) {
      recentRecipients = api("/mail/messages?folder=Sent&limit=200")
        .then((data) => data.messages.flatMap((m) => splitRecipients(m.to)))
        .catch(() => []);
    }
    const contacts = contactsCache.length ? contactsCache : await loadContacts().catch(() => []);
    const seen = new Set();
    const out = [];
    for (const r of [...contacts.filter((c) => c.email).map((c) => ({ name: c.name || "", address: c.email })), ...(await recentRecipients)]) {
      const key = r.address.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(r);
    }
    return out;
  }

  // A To/Cc/Bcc field as an ARIA combobox with a suggestion listbox.
  let suggestCount = 0;
  function attachSuggestions(input) {
    const box = node("ul", "web-suggest");
    box.id = `web-suggest-${++suggestCount}`;
    box.setAttribute("role", "listbox");
    box.setAttribute("aria-label", t("Suggestions"));
    box.hidden = true;
    input.setAttribute("role", "combobox");
    input.setAttribute("aria-autocomplete", "list");
    input.setAttribute("aria-expanded", "false");
    input.setAttribute("aria-controls", box.id);
    input.autocomplete = "off";
    input.parentElement.appendChild(box);
    let items = [];
    let active = -1;
    const label = (r) => (!r.name ? r.address : /[,;"]/.test(r.name) ? `"${r.name.replace(/"/g, "")}" <${r.address}>` : `${r.name} <${r.address}>`);
    const close = () => {
      box.hidden = true;
      items = [];
      active = -1;
      input.setAttribute("aria-expanded", "false");
      input.removeAttribute("aria-activedescendant");
    };
    const mark = () => {
      [...box.children].forEach((option, index) => option.setAttribute("aria-selected", String(index === active)));
      if (active >= 0) input.setAttribute("aria-activedescendant", box.children[active].id);
      else input.removeAttribute("aria-activedescendant");
    };
    const choose = (r) => {
      const head = input.value.replace(/[^,;]*$/, "");
      input.value = `${head}${head && !/\s$/.test(head) ? " " : ""}${label(r)}, `;
      close();
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.focus();
    };
    input.addEventListener("input", async (event) => {
      if (event.isTrusted === false) return;
      const typed = input.value.split(/[,;]/).pop().trim().toLowerCase();
      if (!typed) return close();
      const taken = new Set(addressesOf(input.value).map((a) => a.toLowerCase()));
      const all = await recipientCandidates();
      items = all
        .filter((r) => !taken.has(r.address.toLowerCase()) || r.address.toLowerCase() === typed)
        .filter((r) => r.address.toLowerCase().includes(typed) || r.name.toLowerCase().includes(typed))
        .slice(0, 8);
      box.textContent = "";
      items.forEach((r, index) => {
        const option = node("li", "web-suggest__item", label(r));
        option.id = `${box.id}-${index}`;
        option.setAttribute("role", "option");
        option.addEventListener("mousedown", (e) => {
          e.preventDefault();
          choose(r);
        });
        box.appendChild(option);
      });
      active = items.length ? 0 : -1;
      box.hidden = !items.length;
      input.setAttribute("aria-expanded", String(Boolean(items.length)));
      mark();
    });
    input.addEventListener("keydown", (event) => {
      if (box.hidden) return;
      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        event.preventDefault();
        active = (active + (event.key === "ArrowDown" ? 1 : -1) + items.length) % items.length;
        mark();
      } else if (event.key === "Enter" && active >= 0) {
        event.preventDefault();
        choose(items[active]);
      } else if (event.key === "Escape") {
        event.stopPropagation();
        close();
      }
    });
    input.addEventListener("blur", close);
  }

  // Send later: 8:00 tomorrow, 8:00 next Monday, or a picked time.
  function morningIn(days) {
    const at = new Date();
    at.setDate(at.getDate() + days);
    at.setHours(8, 0, 0, 0);
    return at;
  }

  function localInputValue(date) {
    const pad = (n) => String(n).padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  function sendLaterMenu(anchor, run) {
    closeMenus();
    const menu = node("div", "mt-flyout mt-flyout--context");
    menu.id = "web-more-menu";
    menu.setAttribute("role", "menu");
    const when = (date) => date.toLocaleString(LOCALE, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
    const monday = morningIn(((8 - new Date().getDay()) % 7) || 7);
    const entries = [
      [t("Tomorrow 8:00"), morningIn(1)],
      [t("Monday 8:00"), monday],
    ];
    for (const [label, date] of entries) {
      const item = node("button", "mt-flyout__item", `${label} · ${when(date)}`);
      item.type = "button";
      item.setAttribute("role", "menuitem");
      item.addEventListener("click", () => {
        closeMenus();
        run(date);
      });
      menu.appendChild(item);
    }
    const pick = node("button", "mt-flyout__item", t("Pick date and time…"));
    pick.type = "button";
    pick.setAttribute("role", "menuitem");
    pick.addEventListener("click", () => {
      closeMenus();
      const field = node("input", "mt-input");
      field.type = "datetime-local";
      field.min = localInputValue(new Date());
      field.max = localInputValue(new Date(Date.now() + 30 * 86400000));
      field.value = localInputValue(morningIn(1));
      dialog(t("Send later"), field, t("Schedule"), (value) => {
        const date = new Date(value);
        if (!(date > new Date()) || date - new Date() > 30 * 86400000) {
          toast(t("Choose a time within the next 30 days."), "error");
          return false;
        }
        run(date);
      });
    });
    menu.appendChild(pick);
    placeMenu(menu, anchor, null, 260);
    menu.querySelector("button").focus();
  }

  // `preset` fills in fields of a new message ({to, subject, text}). Mode
  // "draft" edits the draft open in the reading pane.
  function openCompose(mode, preset) {
    // Shared mailboxes are read-only: no sending as them, no replies from them.
    if (state.shared) return toast(t("Switch to your own mailbox to write mail."), "error");
    closeCompose();
    const original = mode === "new" ? null : current;
    const draft = { to: "", cc: "", subject: "", text: "", inReplyTo: "", references: "", forward: null, ...preset };
    // The rich editor starts from sanitised HTML: the quoted original or the draft.
    let richStart = null;
    if (original && mode === "draft") {
      draft.to = original.to || "";
      draft.cc = original.cc || "";
      draft.subject = original.subject || "";
      draft.text = original.text || "";
      draft.inReplyTo = original.in_reply_to || "";
      draft.references = original.references || "";
      // Its attachments go along from the saved draft (replaced on save).
      if (original.attachments.length) {
        draft.forward = { folder: original.folder, uid: original.uid, attachments: [...original.attachments], fromDraft: true };
      }
      richStart = original.html ? sanitizeHtml(original.html) : textFragment(original.text);
    } else if (original) {
      const quoted = document.createElement("blockquote");
      quoted.appendChild(original.html ? sanitizeHtml(original.html) : textFragment(original.text));
      richStart = document.createDocumentFragment();
      if (mode === "forward") {
        draft.forward = { folder: original.folder, uid: original.uid, attachments: original.attachments };
        draft.subject = prefixed("Fw:", original.subject);
        const forwarded = t("---------- Forwarded message ----------\nFrom: {from}\nDate: {date}\nSubject: {subject}\nTo: {to}\n\n", { from: original.from, date: original.date, subject: original.subject, to: original.to });
        draft.text = `\n\n${forwarded}${original.text || ""}`;
        quoted.prepend(textFragment(forwarded));
      } else {
        const own = state.address.toLowerCase();
        draft.to = addressesOf(original.reply_to || original.from).join(", ");
        if (mode === "reply-all") {
          draft.cc = addressesOf(`${original.to},${original.cc}`)
            .filter((a) => a.toLowerCase() !== own && !draft.to.toLowerCase().includes(a.toLowerCase()))
            .join(", ");
        }
        draft.subject = prefixed("Re:", original.subject);
        draft.text = quote(original);
        draft.inReplyTo = original.message_id || "";
        draft.references = original.message_id || "";
        richStart.appendChild(node("div", "", t("On {date}, {from} wrote:", { date: original.date, from: original.from })));
      }
      richStart.appendChild(quoted);
    }

    const pane = node("section", "web-compose");
    pane.id = "web-compose";
    pane.setAttribute("aria-label", t("New message"));
    pane.appendChild(composeResizer(pane));
    const head = node("header", "web-compose__head");
    head.appendChild(node("h2", "", mode === "new" ? t("New message") : draft.subject));
    const headActions = node("div", "web-compose__headactions");
    const close = node("button", "web-compose__headbtn");
    close.type = "button";
    close.title = t("Save and close");
    close.setAttribute("aria-label", t("Save and close"));
    close.appendChild(icon("Close"));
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
    const fromRow = node("label", "web-compose__field");
    fromRow.appendChild(node("span", "web-compose__label", t("From")));
    const fromSelect = node("select", "mt-select");
    fromSelect.setAttribute("aria-label", t("From"));
    fromRow.appendChild(fromSelect);
    fields.appendChild(fromRow);
    api("/mail/identities")
      .then((data) => {
        for (const identity of data.identities) {
          const option = node("option", "", identity);
          option.value = identity;
          fromSelect.appendChild(option);
        }
        fromRow.hidden = data.identities.length < 2;
      })
      .catch(() => {
        fromRow.hidden = true;
      });
    const to = field(t("To"), draft.to);
    const cc = field(t("Cc"), draft.cc);
    const bcc = field(t("Bcc"), "");
    for (const input of [to, cc, bcc]) attachSuggestions(input);
    const subject = field(t("Subject"), draft.subject, " web-compose__input--subject");
    pane.appendChild(fields);

    // Rich editor (default) or plain text, remembered per browser.
    let plain = localSetting("rmail.web.compose.plain") === "1";
    try {
      document.execCommand("styleWithCSS", false, false);
    } catch (_) {
      // Older engines: tags are the default anyway.
    }
    const toolbar = node("div", "web-compose__format");
    toolbar.setAttribute("role", "toolbar");
    toolbar.setAttribute("aria-label", t("Formatting"));
    const editor = node("div", "web-compose__body web-compose__editor");
    editor.contentEditable = "true";
    editor.setAttribute("role", "textbox");
    editor.setAttribute("aria-multiline", "true");
    editor.setAttribute("aria-label", t("Message body"));
    const format = (command, value) => {
      editor.focus();
      document.execCommand(command, false, value);
      editor.dispatchEvent(new Event("input", { bubbles: true }));
    };
    const insertLink = () => {
      const selection = window.getSelection();
      const range = selection.rangeCount && editor.contains(selection.anchorNode) ? selection.getRangeAt(0).cloneRange() : null;
      askText(t("Link address"), "https://", t("Insert"), (url) => {
        if (!URL_OK.test(url)) {
          toast(t("Use an http, https or mailto address."), "error");
          return false;
        }
        editor.focus();
        if (range) {
          selection.removeAllRanges();
          selection.addRange(range);
        }
        if (range && !range.collapsed) {
          format("createLink", url);
        } else {
          const link = document.createElement("a");
          link.href = url;
          link.textContent = url;
          (range || document.createRange()).insertNode(link);
          editor.dispatchEvent(new Event("input", { bubbles: true }));
        }
      });
    };
    const TOOLS = [
      ["B", t("Bold (Ctrl+B)"), () => format("bold"), "web-formatbtn--bold"],
      ["I", t("Italic (Ctrl+I)"), () => format("italic"), "web-formatbtn--italic"],
      ["U", t("Underline (Ctrl+U)"), () => format("underline"), "web-formatbtn--underline"],
      null,
      ["•", t("Bulleted list"), () => format("insertUnorderedList")],
      ["1.", t("Numbered list"), () => format("insertOrderedList")],
      ["❝", t("Quote"), () => format("formatBlock", "blockquote")],
      null,
      [null, t("Link"), insertLink, "", "Link"],
      ["T̸", t("Clear formatting"), () => {
        format("removeFormat");
        format("unlink");
        format("formatBlock", "div");
      }],
    ];
    for (const tool of TOOLS) {
      if (!tool) {
        toolbar.appendChild(node("span", "web-compose__formatdivider"));
        continue;
      }
      const [glyph, label, run, extra, iconName] = tool;
      const button = node("button", `web-formatbtn ${extra || ""}`);
      button.type = "button";
      button.title = label;
      button.setAttribute("aria-label", label);
      button.appendChild(iconName ? icon(iconName) : node("span", "", glyph));
      button.firstChild.setAttribute("aria-hidden", "true");
      // Keep the editor's selection when the button is pressed.
      button.addEventListener("mousedown", (event) => event.preventDefault());
      button.addEventListener("click", run);
      toolbar.appendChild(button);
    }
    editor.addEventListener("keydown", (event) => {
      if (!(event.ctrlKey || event.metaKey) || event.altKey) return;
      const command = { b: "bold", i: "italic", u: "underline" }[event.key.toLowerCase()];
      if (!command) return;
      event.preventDefault();
      format(command);
    });
    const body = node("textarea", "web-compose__body");
    body.setAttribute("aria-label", t("Message body"));
    const signature = state.signature ? `\n\n-- \n${state.signature}` : "";
    if (mode === "draft") {
      body.value = draft.text;
      editor.appendChild(richStart);
    } else {
      body.value = `${signature}${draft.text}`;
      editor.appendChild(document.createElement("br"));
      if (signature) editor.appendChild(textFragment(signature));
      if (richStart) editor.appendChild(richStart);
    }
    pane.append(toolbar, editor, body);

    // Attachments: picked, dropped or pasted (non-image) files.
    const attached = [];
    const files = node("input");
    files.type = "file";
    files.multiple = true;
    files.hidden = true;
    const attachList = node("div", "web-attachments");
    const inlineBytes = () => [...editor.querySelectorAll("img")].reduce((sum, img) => sum + Math.floor(((img.getAttribute("src") || "").length * 3) / 4), 0);
    const roomFor = (bytes) => {
      const used = attached.reduce((sum, file) => sum + file.size, 0) + inlineBytes();
      if (used + bytes <= MAX_ATTACH_BYTES) return true;
      toast(t("Attachments can be at most 35 MB in total."), "error");
      return false;
    };
    const renderAttached = () => {
      attachList.textContent = "";
      attached.forEach((file, index) => {
        const chip = node("span", "web-attachment");
        chip.appendChild(icon("Attach"));
        chip.appendChild(node("span", "web-attachment__name", file.name));
        chip.appendChild(node("span", "web-attachment__size", formatSize(file.size)));
        const remove = node("button", "mt-icon-btn web-attachment__remove");
        remove.type = "button";
        remove.title = t("Remove {name}", { name: file.name });
        remove.setAttribute("aria-label", t("Remove {name}", { name: file.name }));
        remove.appendChild(icon("Cancel"));
        remove.addEventListener("click", () => {
          attached.splice(index, 1);
          renderAttached();
          markDirty();
        });
        chip.appendChild(remove);
        attachList.appendChild(chip);
      });
    };
    const addFiles = (list) => {
      for (const file of list) {
        if (!roomFor(file.size)) break;
        attached.push(file);
      }
      renderAttached();
      markDirty();
    };
    files.addEventListener("change", () => {
      addFiles(files.files);
      files.value = "";
    });
    pane.appendChild(attachList);

    // Drop files anywhere on the compose window to attach them.
    const dropZone = node("div", "web-compose__drop", t("Drop files to attach"));
    dropZone.hidden = true;
    pane.appendChild(dropZone);
    let dragDepth = 0;
    const carriesFiles = (event) => [...(event.dataTransfer?.types || [])].includes("Files");
    pane.addEventListener("dragenter", (event) => {
      if (!carriesFiles(event)) return;
      event.preventDefault();
      dragDepth += 1;
      dropZone.hidden = false;
    });
    pane.addEventListener("dragover", (event) => {
      if (carriesFiles(event)) event.preventDefault();
    });
    pane.addEventListener("dragleave", () => {
      dragDepth = Math.max(0, dragDepth - 1);
      if (!dragDepth) dropZone.hidden = true;
    });
    pane.addEventListener(
      "drop",
      (event) => {
        if (!carriesFiles(event)) return;
        event.preventDefault();
        event.stopPropagation();
        dragDepth = 0;
        dropZone.hidden = true;
        addFiles(event.dataTransfer.files);
      },
      true,
    );

    // Paste: images become inline images (sent as Content-ID parts), HTML is
    // sanitised, plain text stays the browser's.
    editor.addEventListener("paste", (event) => {
      const data = event.clipboardData;
      if (!data) return;
      const images = [...data.files].filter((file) => /^image\/(png|jpeg|gif|webp)$/.test(file.type));
      const html = data.getData("text/html");
      if (!images.length && !html) return;
      event.preventDefault();
      if (images.length) {
        for (const file of images) {
          if (!roomFor(file.size)) break;
          const reader = new FileReader();
          reader.onload = () => format("insertImage", String(reader.result));
          reader.readAsDataURL(file);
        }
        return;
      }
      const selection = window.getSelection();
      if (!selection.rangeCount) return;
      const range = selection.getRangeAt(0);
      range.deleteContents();
      const fragment = sanitizeHtml(html);
      const last = fragment.lastChild;
      range.insertNode(fragment);
      if (last) {
        range.setStartAfter(last);
        range.collapse(true);
        selection.removeAllRanges();
        selection.addRange(range);
      }
      editor.dispatchEvent(new Event("input", { bubbles: true }));
    });

    // Forwarding: the original's attachments go along unless unticked. A
    // draft being edited keeps its attachments (no choice to make).
    const keepOriginal = node("input");
    keepOriginal.type = "checkbox";
    keepOriginal.checked = true;
    const originalList = node("div", "web-attachments");
    const renderOriginal = () => {
      originalList.textContent = "";
      if (!draft.forward || !draft.forward.attachments.length) return;
      if (draft.forward.fromDraft) {
        originalList.appendChild(node("span", "web-setting__label", t("Attachments:")));
      } else {
        const label = node("label", "web-setting");
        label.append(keepOriginal, node("span", "web-setting__label", ` ${t("Include the original attachments:")}`));
        originalList.appendChild(label);
      }
      for (const attachment of draft.forward.attachments) {
        const chip = node("span", "web-attachment");
        chip.appendChild(icon("Attach"));
        chip.appendChild(node("span", "web-attachment__name", attachment.name));
        chip.appendChild(node("span", "web-attachment__size", formatSize(attachment.size)));
        originalList.appendChild(chip);
      }
    };
    renderOriginal();
    pane.appendChild(originalList);

    const foot = node("footer", "web-compose__foot");
    const send = node("button", "web-send", t("Send"));
    send.type = "button";
    const later = node("button", "mt-btn", t("Send later"));
    later.type = "button";
    later.setAttribute("aria-haspopup", "menu");
    const attach = node("button", "mt-btn", t("Attach"));
    attach.type = "button";
    attach.addEventListener("click", () => files.click());
    const save = node("button", "mt-btn", t("Save draft"));
    save.type = "button";
    const discard = node("button", "mt-btn", t("Discard"));
    discard.type = "button";
    const plainToggle = node("button", "mt-btn", t("Plain text"));
    plainToggle.type = "button";
    foot.append(send, later, attach, save, discard, plainToggle);
    if (state.canned.length) {
      const canned = node("select", "mt-select");
      canned.setAttribute("aria-label", t("Insert a canned response"));
      canned.appendChild(node("option", "", t("Insert canned response")));
      canned.options[0].value = "";
      state.canned.forEach((entry, index) => {
        const option = node("option", "", entry.name);
        option.value = String(index);
        canned.appendChild(option);
      });
      canned.addEventListener("change", () => {
        const entry = state.canned[Number(canned.value)];
        canned.value = "";
        if (!entry) return;
        if (plain) {
          body.setRangeText(entry.text, body.selectionStart, body.selectionEnd, "end");
          body.focus();
        } else {
          format("insertText", entry.text);
        }
      });
      foot.appendChild(canned);
    }
    const saved = node("span", "web-compose__saved");
    saved.setAttribute("aria-live", "polite");
    foot.append(node("span", "web-compose__footspacer"), saved, files);
    pane.appendChild(foot);

    const showMode = () => {
      toolbar.hidden = plain;
      editor.hidden = plain;
      body.hidden = !plain;
      plainToggle.setAttribute("aria-pressed", String(plain));
    };
    plainToggle.addEventListener("click", () => {
      plain = !plain;
      localSetting("rmail.web.compose.plain", plain ? "1" : "0");
      if (plain) {
        body.value = editorText(editor);
      } else {
        editor.textContent = "";
        editor.appendChild(textFragment(body.value));
      }
      showMode();
      (plain ? body : editor).focus();
      markDirty();
    });
    showMode();

    // The message as sent or saved; `attachments` are the files read so far.
    function message(attachments) {
      const out = {
        to: addressesOf(to.value),
        cc: addressesOf(cc.value),
        bcc: addressesOf(bcc.value),
        subject: subject.value,
        text: plain ? body.value : editorText(editor),
        from: fromSelect.value || null,
        in_reply_to: draft.inReplyTo || null,
        references: draft.references || null,
        attachments,
        // The original goes along for its formatted (HTML) version; its attachments only when ticked.
        forward: draft.forward ? { folder: draft.forward.folder, uid: draft.forward.uid, attachments: draft.forward.fromDraft || keepOriginal.checked } : null,
      };
      if (!plain) {
        // Pasted and quoted images go as Content-ID parts, not data: URLs.
        const copy = editor.cloneNode(true);
        let count = 0;
        const stamp = Date.now().toString(36);
        for (const img of copy.querySelectorAll("img")) {
          const match = /^data:(image\/(png|jpeg|gif|webp));base64,(.*)$/i.exec(img.getAttribute("src") || "");
          if (!match) continue;
          count += 1;
          const cid = `img${count}.${stamp}@rmail`;
          attachments.push({ name: `image-${count}.${match[2].toLowerCase()}`, type: match[1].toLowerCase(), data: match[3], cid });
          img.setAttribute("src", `cid:${cid}`);
        }
        // Serialises our own DOM; XHTML from older browsers is fine for the server's sanitiser.
        out.html = copy.getHTML ? copy.getHTML() : [...copy.childNodes].map((n) => new XMLSerializer().serializeToString(n)).join("");
      }
      return out;
    }

    async function payload() {
      const attachments = [];
      for (const file of attached) {
        const data = await new Promise((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result).split(",")[1] || "");
          reader.onerror = () => reject(new Error(t("Could not read {name}", { name: file.name })));
          reader.readAsDataURL(file);
        });
        attachments.push({ name: file.name, type: file.type || "application/octet-stream", data });
      }
      return message(attachments);
    }

    // Autosave: ~10 s after the last change, one save at a time; each save
    // replaces the previous one (the server returns the new draft's uid).
    let draftUid = mode === "draft" && original ? original.uid : null;
    let dirty = false;
    let saving = null;
    let timer = null;
    let sending = false;
    function markDirty() {
      dirty = true;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => saveDraft(true), 10000);
    }
    async function saveDraft(quiet) {
      while (saving) await saving;
      if (!dirty || sending) return true;
      dirty = false;
      const included = attached.slice();
      saving = (async () => {
        try {
          const request = await payload();
          request.replace_uid = draftUid;
          const result = await api("/mail/draft", { method: "POST", body: request });
          if (result.uid) {
            draftUid = result.uid;
            // An edited draft's attachments now include the files just saved.
            if (draft.forward && draft.forward.fromDraft) {
              draft.forward.uid = result.uid;
              draft.forward.attachments.push(...included.map((file) => ({ name: file.name, size: file.size })));
              attached.splice(0, included.length);
              renderAttached();
              renderOriginal();
            }
          }
          saved.textContent = t("Saved {time}", { time: new Date().toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" }) });
          return true;
        } catch (error) {
          dirty = true;
          if (!quiet) toast(error.message, "error");
          return false;
        }
      })();
      const ok = await saving;
      saving = null;
      return ok;
    }
    pane.addEventListener("input", markDirty);
    pane.addEventListener("change", markDirty);
    // Closing the tab: a last save without file attachments (a page-close
    // request is limited to ~64 KB and cannot read files).
    const onPageHide = () => {
      if (!dirty || sending || attached.length || !state.token) return;
      const request = message([]);
      request.replace_uid = draftUid;
      const json = JSON.stringify(request);
      if (json.length > 60000) return;
      fetch("/api/v1/user/mail/draft", {
        method: "POST",
        keepalive: true,
        headers: { Authorization: `Bearer ${state.token}`, "Content-Type": "application/json" },
        body: json,
      }).catch(() => {});
    };
    window.addEventListener("pagehide", onPageHide);
    pane.cleanup = () => {
      window.clearTimeout(timer);
      window.removeEventListener("pagehide", onPageHide);
    };
    // Another compose window replacing this one keeps its changes.
    pane.saveNow = () => saveDraft(true);

    // Reply-all to a mailing list or to many people: ask once.
    let warned = false;
    function replyAllWarning() {
      if (warned || mode !== "reply-all" || localSetting("rmail.web.replyAllWarn") === "0") return "";
      const count = [to, cc, bcc].reduce((sum, input) => sum + addressesOf(input.value).length, 0);
      if (original && original.list) return t("You are replying to a mailing list.");
      return count > 10 ? t("You are replying to {count} people.", { count }) : "";
    }

    async function deliver(sendAt) {
      sending = true;
      send.disabled = true;
      later.disabled = true;
      window.clearTimeout(timer);
      try {
        while (saving) await saving;
        const request = await payload();
        request.draft_uid = draftUid;
        if (sendAt) request.send_at = Math.floor(sendAt.getTime() / 1000);
        await api("/mail/send", { method: "POST", body: request });
        if (original && (mode === "reply" || mode === "reply-all")) {
          await api("/mail/flags", {
            method: "POST",
            body: { folder: original.folder, uids: [original.uid], add: ["\\Answered"] },
          }).catch(() => {});
        }
        toast(sendAt ? t("Scheduled for {time}.", { time: sendAt.toLocaleString(LOCALE) }) : t("Sent."));
        dirty = false;
        closeCompose();
        refresh();
      } catch (error) {
        sending = false;
        toast(error.message, "error");
      } finally {
        send.disabled = false;
        later.disabled = false;
      }
    }

    function confirmThen(run) {
      const warning = replyAllWarning();
      if (!warning) return run();
      dialog(t("Reply to all?"), node("p", "", warning), t("Send anyway"), () => {
        warned = true;
        run();
      });
    }

    send.addEventListener("click", () => confirmThen(() => deliver(null)));
    later.addEventListener("click", (event) => {
      // The page's outside-click handler would close the menu at once.
      event.stopPropagation();
      sendLaterMenu(later, (date) => confirmThen(() => deliver(date)));
    });
    save.addEventListener("click", async () => {
      dirty = true;
      if (await saveDraft(false)) {
        toast(t("Draft saved."));
        closeCompose();
        refresh();
      }
    });
    // Autosaves replace drafts: an open Drafts list shows old uids.
    const refresh = () => {
      loadFolders().catch(() => {});
      if (/^drafts$/i.test(state.folder) && !state.search) openFolder(state.folder);
    };
    close.addEventListener("click", async () => {
      window.clearTimeout(timer);
      if (dirty && !(await saveDraft(false))) return;
      closeCompose();
      if (draftUid) refresh();
    });
    discard.addEventListener("click", async () => {
      window.clearTimeout(timer);
      dirty = false;
      sending = true; // no autosave after this
      while (saving) await saving;
      if (draftUid) await api("/mail/delete", { method: "POST", body: { folder: "Drafts", uids: [draftUid] } }).catch(() => {});
      closeCompose();
      if (draftUid) {
        toast(t("Draft discarded."));
        refresh();
      }
    });

    document.body.appendChild(pane);
    const start = plain ? body : editor;
    // A new message starts in To; reply, forward and drafts with recipients in the body.
    const inBody = Boolean(draft.to) || mode === "draft";
    (inBody ? start : to).focus();
    // Type above the quoted text and signature, not after them. A selection in
    // the rich editor would also move focus there, so only when it has focus.
    if (!inBody) {
      body.scrollTop = 0;
      editor.scrollTop = 0;
    } else if (plain) {
      body.setSelectionRange(0, 0);
      body.scrollTop = 0;
    } else {
      const range = document.createRange();
      range.setStart(editor, 0);
      range.collapse(true);
      window.getSelection().removeAllRanges();
      window.getSelection().addRange(range);
      editor.scrollTop = 0;
    }
  }

  function closeCompose() {
    const pane = el("web-compose");
    if (!pane) return;
    if (pane.saveNow) pane.saveNow();
    if (pane.cleanup) pane.cleanup();
    pane.remove();
  }

  // ---- settings: out-of-office and inbox rules -------------------------------

  // `startRule` (optional) opens Settings on Inbox rules with that new rule in the editor.
  async function openSettings(startRule) {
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
    const prefs = await api("/mail/prefs").catch(() => ({ display_name: "", signature: "" }));
    const personal = node("section", "web-settings__section");
    personal.appendChild(node("h3", "", t("Your account")));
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
    body.appendChild(personal);
    body.appendChild(await passkeySection());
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
        vacation: { enabled: enabled.checked, subject: subject.value, message: message.value, days: Number(days.value) || 7 },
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

  // ---- folders: create, rename, delete ----------------------------------------

  function askText(title, value, confirmLabel, run) {
    const field = node("input", "mt-input");
    field.value = value || "";
    dialog(title, field, confirmLabel, run);
  }

  // A modal with one control (input or select; a plain text node asks to confirm).
  function dialog(title, field, confirmLabel, run, allowEmpty) {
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

  function newFolder(parent) {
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
    dialog(t("Colour and icon of {folder}", { folder: folderLabel(name) }), box, t("Save"), () =>
      setFolderStyles({ [name]: { color: color.value, icon: iconName.value } }));
  }

  // Merge `patches` (folder -> fields) into the folder styles and save them;
  // empty fields are dropped, and a folder with none left loses its entry.
  // One save at a time: each builds on the one before, so two quick changes both stay.
  // The queue belongs to one session and mailbox: after a sign-out or switch a
  // new one starts (an answer for the old one may never come), and old jobs drop.
  let styleSaves = { session: null, last: Promise.resolve() };
  function setFolderStyles(patches) {
    const session = `${state.token}|${state.mailboxGen}`;
    if (styleSaves.session !== session) styleSaves = { session, last: Promise.resolve() };
    const queue = styleSaves;
    const current = () => `${state.token}|${state.mailboxGen}` === session;
    const run = queue.last.then(() => (current() ? saveFolderStyles(patches, current) : false));
    queue.last = run.catch(() => {});
    return run;
  }

  async function saveFolderStyles(patches, current) {
    const styles = { ...state.folderStyles };
    for (const [name, patch] of Object.entries(patches)) {
      const next = { ...styles[name], ...patch };
      for (const key of Object.keys(next)) if (!next[key]) delete next[key];
      if (Object.keys(next).length) styles[name] = next;
      else delete styles[name];
    }
    if (!(await saveStyles({ folder_styles: styles })) || !current()) return false;
    state.folderStyles = styles;
    renderFolders();
    return true;
  }

  // Move a folder one place up (-1) or down (1) among its siblings; the first
  // move numbers them all, so the order holds from then on.
  function moveFolder(name, step) {
    const list = folderSiblings(name).map((f) => f.name);
    const i = list.indexOf(name);
    const j = i + step;
    if (i < 0 || j < 0 || j >= list.length) return;
    [list[i], list[j]] = [list[j], list[i]];
    setFolderStyles(Object.fromEntries(list.map((n, k) => [n, { order: k + 1 }])));
  }

  const ARCHIVE_CHOICES = [
    ["", "None"],
    ["inherit", "Use parent folder policy"],
    ["365", "Move to Archive after 1 year"],
    ["1825", "Move to Archive after 5 years"],
    ["custom", "Custom (number of days)"],
  ];
  const RETENTION_CHOICES = [
    ["", "None"],
    ["inherit", "Use parent folder policy"],
    ["7", "Delete after 1 week"],
    ["30", "Delete after 1 month"],
    ["182", "Delete after 6 months"],
    ["365", "Delete after 1 year"],
    ["1825", "Delete after 5 years"],
    ["never", "Never delete"],
  ];

  // The folder's archive and retention policy, which the server applies hourly.
  async function folderPolicy(name) {
    // Fresh from the server: a rename or delete moves policies there.
    const token = state.token;
    try {
      const policies = (await api("/mail/prefs")).folder_policies || {};
      if (state.token !== token) return; // signed out (or in as someone else) meanwhile
      state.folderPolicies = policies;
    } catch (error) {
      toast(error.message, "error");
      return;
    }
    const current = state.folderPolicies[name] || {};
    const choose = (choices, mode, days) => {
      const select = node("select", "mt-select");
      const list = choices
        .filter(([key]) => key !== "inherit" || name.includes("."))
        .map(([key, text]) => [key, t(text)]);
      const value = mode === "days" ? String(days) : mode || "";
      const listed = list.some(([key]) => key === value);
      // A period set some other way than the listed ones still shows.
      if (!listed && !list.some(([key]) => key === "custom")) list.push([value, t("After {count} days", { count: days })]);
      for (const [key, text] of list) {
        const option = node("option", "", text);
        option.value = key;
        select.appendChild(option);
      }
      select.value = listed || !list.some(([key]) => key === "custom") ? value : "custom";
      return select;
    };
    const archive = choose(ARCHIVE_CHOICES, current.archive, current.archive_days);
    const retention = choose(RETENTION_CHOICES, current.retention, current.retention_days);
    const days = node("input", "mt-input");
    days.type = "number";
    days.min = "1";
    days.max = "36500";
    days.value = current.archive === "days" ? String(current.archive_days) : "";
    const daysRow = labelled(t("Archive after (days)") + " ", days);
    const showDays = () => {
      // .web-setting sets display, which would beat the hidden attribute.
      daysRow.style.display = archive.value === "custom" ? "" : "none";
    };
    archive.addEventListener("change", showDays);
    showDays();
    const box = node("div", "web-folder-style");
    box.append(
      labelled(t("Archive") + " ", archive),
      daysRow,
      labelled(t("Retention") + " ", retention),
      node("p", "web-setting__hint", t("Retention deletes mail: older messages move to Trash, and in Trash and Junk they are deleted for good. Policies run every hour, by arrival date.")),
    );
    const split = (value, custom) =>
      ["", "inherit", "never"].includes(value) ? [value, 0] : ["days", value === "custom" ? custom : Number(value)];
    dialog(t("Policies of {folder}", { folder: folderLabel(name) }), box, t("Save"), async () => {
      const custom = Number(days.value);
      if (archive.value === "custom" && !(Number.isInteger(custom) && custom >= 1 && custom <= 36500)) {
        toast(t("Enter a number of days from 1 to 36500."), "error");
        return false;
      }
      const [archiveMode, archiveDays] = split(archive.value, custom);
      const [retentionMode, retentionDays] = split(retention.value, 0);
      const policy = { archive: archiveMode, archive_days: archiveDays, retention: retentionMode, retention_days: retentionDays };
      if (state.token !== token) return true;
      try {
        await api("/mail/folders/policy", { method: "POST", body: { name, ...policy } });
      } catch (error) {
        toast(error.message, "error");
        return false;
      }
      const policies = { ...state.folderPolicies };
      if (archiveMode || retentionMode) policies[name] = policy;
      else delete policies[name];
      state.folderPolicies = policies;
      toast(t("Policies saved."));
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

  function folderMenu(anchor, name = state.folder, at) {
    closeMenus();
    const menu = node("div", "mt-flyout mt-flyout--context");
    menu.id = "web-more-menu";
    // Folder names are case-sensitive; only INBOX matches in any case.
    const folder = state.folders.find((f) => f.name === name || (f.name.toUpperCase() === "INBOX" && name.toUpperCase() === "INBOX")) || { name, subscribed: true };
    const entries = [[t("New subfolder"), () => newFolder(folder.name)], [t("Colour and icon…"), () => folderStyle(folder.name)]];
    // From the list's options button: the open folder's list.
    if (anchor && !state.search) entries.unshift([t("Jump to date…"), jumpToDate]);
    const style = state.folderStyles[folder.name] || {};
    const siblings = folderSiblings(folder.name).map((f) => f.name);
    const place = siblings.indexOf(folder.name);
    entries.push([style.favorite ? t("Remove from favorites") : t("Add to favorites"), () =>
      setFolderStyles({ [folder.name]: { favorite: !style.favorite } })]);
    if (place > 0) entries.push([t("Move up"), () => moveFolder(folder.name, -1)]);
    if (place >= 0 && place < siblings.length - 1) entries.push([t("Move down"), () => moveFolder(folder.name, 1)]);
    entries.push(
      [style.count === "total" ? t("Show unread count") : t("Show total count"), () =>
        setFolderStyles({ [folder.name]: { count: style.count === "total" ? "" : "total" } })],
      [t("Archive and retention…"), () => folderPolicy(folder.name)],
    );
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

  // ---- calendar and people -------------------------------------------------------

  let contactsCache = [];

  function showView(name) {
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

  function labelled(label, control) {
    const row = node("label", "web-setting");
    row.append(node("span", "web-setting__label", label), control);
    return row;
  }

  function when(event) {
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

  function addOptions(select, list) {
    for (const [value, label] of list) {
      const option = node("option", "", label);
      option.value = value;
      select.appendChild(option);
    }
  }

  // Browser-local wall clock: "2026-11-02T10:00:00".
  function wallTime(date) {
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
        if (freq.value !== "none" && ends.value === "until") {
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
  const calState = { date: null, view: null, mini: null, search: "", hidden: new Set(), occ: [], scroll: undefined, sideClosed: false, owners: [], load: 0 };
  const calDay = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate());
  const calAddDays = (d, n) => { const x = new Date(d); x.setDate(x.getDate() + n); return x; };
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
  const calOpt = (key, fallback) => { const v = localSetting(`rmail.cal.${key}`); return v === null ? fallback : v; };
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
    const mine = !state.address || event.owner === state.address;
    return { event, start, end, key: `${event.uid}@${start.getTime()}`, mine, editable: mine && !event.scheduled, allDay: event.all_day || end - start >= 86400000 };
  }
  const calColor = (occ) => CAL_COLORS[Math.max(0, calState.owners.indexOf(occ.event.owner)) % CAL_COLORS.length];
  const calOwnerName = (owner) => (owner === state.address || !owner ? t("Calendar") : owner);

  function calVisible() {
    const q = calState.search.trim().toLowerCase();
    return calState.occ.filter((o) => !calState.hidden.has(o.event.owner) && (!q || `${o.event.summary} ${o.event.location}`.toLowerCase().includes(q)));
  }

  async function openCalendar() {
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
  document.addEventListener("pointerdown", (event) => {
    if (calPopover && !calPopover.contains(event.target) && !event.target.closest(".web-cal__col, .web-cal__mcell, .web-cal__allcell, .web-cal__ev, .web-cal__chip, .web-cal__aev")) calClosePop();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && calPopover) calClosePop();
  });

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
            body: { summary: title.value.trim(), location: location.value.trim(), description: notes.value, reminder: reminderValue(reminder), repeat: series && series.freq !== "none" ? series : undefined, ...calTimes(start, end, isAllDay) },
          });
          toast(t("Added “{title}”.", { title: title.value.trim() }));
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
    try {
      shares = (await api("/calendar/shares")).shares || [];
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
    pop.appendChild(node("p", "web-setting__hint", t("Keys: N new event, T today, ← → previous/next, 1 day, 2 work week, 3 week, 4 month, 5 agenda.")));
    const rect = anchor.getBoundingClientRect();
    calPlace(pop, rect.left - 300, rect.bottom);
  }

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

  async function loadContacts() {
    const data = await api("/contacts");
    contactsCache = data.contacts;
    return contactsCache;
  }

  // ---- To Do (design #7: lists on the left, a board of due-date columns) ----------

  const TD_COLORS = ["#0b6bcb", "#0f8a7e", "#c2410c", "#a21caf", "#4d7c0f", "#b45309", "#0e7490"];
  // `t` is often a task in the To Do code, so its text goes through i18n.t.
  const TD_SMART = [["myday", i18n.t("My Day"), "Clock"], ["important", i18n.t("Important"), "FavoriteStar"], ["planned", i18n.t("Planned"), "Calendar"], ["all", i18n.t("All"), "CheckList"], ["completed", i18n.t("Completed"), "CheckMark"]];
  const TD_BUCKETS = [["over", i18n.t("Overdue")], ["today", i18n.t("Today")], ["tomorrow", i18n.t("Tomorrow")], ["week", i18n.t("This week")], ["later", i18n.t("Later")], ["none", i18n.t("No date")]];
  const TD_BUCKET_DAYS = { today: 0, tomorrow: 1, week: 4, later: 14, none: null };
  const TD_REPEAT = [["none", i18n.t("Doesn't repeat")], ["daily", i18n.t("Daily")], ["weekdays", i18n.t("Weekdays")], ["weekly", i18n.t("Weekly")], ["monthly", i18n.t("Monthly")], ["yearly", i18n.t("Yearly")]];
  const tdState = { list: localSetting("rmail.todo.list") || "myday", q: "", sort: "custom", showDone: false, selected: null, tasks: [], addDue: "", addImportant: false };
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
  const tdDueInline = (day) => (Math.abs(tdDays(day)) <= 1 ? tdDueText(day).toLowerCase() : tdDueText(day));
  const tdExtraLists = () => { try { return JSON.parse(localSetting("rmail.todo.lists") || "[]"); } catch (_) { return []; } };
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

  async function openTasks() {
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
    else if (repeat === "monthly") d.setMonth(d.getMonth() + 1);
    else d.setFullYear(d.getFullYear() + 1);
    return wallTime(d).slice(0, 10);
  }

  // Done / open; a repeating task plans its next one when done.
  async function tdToggle(t) {
    if (!t.completed && t.repeat !== "none" && t.repeat !== "custom") {
      const due = tdNextDue(t.due, t.repeat);
      const reminder = t.reminder ? tdRemAt(due, tdRemHm(t)) : "";
      try {
        const created = await api("/tasks", {
          method: "POST",
          body: { summary: t.summary, notes: t.notes, due, list: t.list, important: t.important, steps: t.steps.map((s) => ({ text: s.text, done: false })), reminder, repeat: t.repeat, order: t.order ?? undefined },
        });
        await tdChange(t, { completed: true, repeat: "none" }, i18n.t("Completed. Next one planned for {date}.", { date: tdDueText(due) }), async () => {
          await api(`/tasks/${encodeURIComponent(created.uid)}`, { method: "DELETE" });
          await api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "PUT", body: { completed: false, repeat: t.repeat } });
        });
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
      const b = tdButton("", "web-td__list", () => { tdState.list = id; tdState.q = ""; tdState.selected = null; localSetting("rmail.todo.list", id); const s = el("web-td-search"); if (s) s.value = ""; tdRender(); }, iconName);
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
    lists.addEventListener("change", () => { tdState.list = lists.value; tdState.selected = null; localSetting("rmail.todo.list", lists.value); tdRender(); });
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
      if (!tdLists().some((l) => l.toLowerCase() === name.toLowerCase())) localSetting("rmail.todo.lists", JSON.stringify([...tdExtraLists(), name]));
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
      await Promise.all(tdState.tasks.filter((t) => t.list === list).map((t) => api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "DELETE" }).catch((error) => toast(error.message, "error"))));
      localSetting("rmail.todo.lists", JSON.stringify(tdExtraLists().filter((l) => l !== list)));
      tdState.list = "tasks";
      close();
      toast(i18n.t("List “{list}” deleted.", { list }));
      tdReload();
    });
    const save = tdButton(i18n.t("Save"), "mt-btn mt-btn--primary", async () => {
      const name = field.value.trim().replace(/,/g, " ");
      if (!name || name === list) return close();
      await Promise.all(tdState.tasks.filter((t) => t.list === list).map((t) => api(`/tasks/${encodeURIComponent(t.uid)}`, { method: "PUT", body: { list: name } }).catch((error) => toast(error.message, "error"))));
      localSetting("rmail.todo.lists", JSON.stringify([...tdExtraLists().filter((l) => l !== list), name]));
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

  function writeTo(addresses) {
    showView("mail");
    openCompose("new");
    const to = document.querySelector("#web-compose .web-compose__input");
    if (to) to.value = addresses.join(", ");
  }

  // ---- contacts (design #78: groups as tabs, list beside the details) ---------------

  const ctState = { group: "all", q: "", sort: localSetting("rmail.contacts.sort") || "first", selected: null, checked: new Set(), contacts: [] };
  const ctExtraGroups = () => { try { return JSON.parse(localSetting("rmail.contacts.groups") || "[]"); } catch (_) { return []; } };
  const ctName = (c) => c.name || [c.first, c.last].filter(Boolean).join(" ") || c.org || c.email || t("(no name)");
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

  async function openPeople() {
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
    const e = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/,/g, "\\,").replace(/;/g, "\\;");
    const tel = { Mobile: "CELL", Home: "HOME,VOICE", Work: "WORK,VOICE", Fax: "FAX" };
    return list.map((c) => [
      "BEGIN:VCARD", "VERSION:3.0", `N:${e(c.last)};${e(c.first)};;;`, `FN:${e(ctName(c))}`,
      c.org && `ORG:${e(c.org)}`, c.title && `TITLE:${e(c.title)}`,
      ...(c.emails || []).map((m) => `EMAIL;TYPE=INTERNET${m.type === "Work" ? ",WORK" : m.type === "Home" ? ",HOME" : ""}:${m.value}`),
      ...(c.phones || []).map((p) => `TEL;TYPE=${tel[p.type] || "VOICE"}:${p.value}`),
      c.address && `ADR;TYPE=HOME:;;${e(c.address)};;;;`, c.birthday && `BDAY:${c.birthday}`, c.note && `NOTE:${e(c.note)}`,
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

    // Bulk actions for ticked contacts.
    const picked = ctState.contacts.filter((c) => ctState.checked.has(c.uid));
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
        await Promise.all(picked.filter((c) => !(c.groups || []).includes(g)).map((c) => api(`/contacts/${encodeURIComponent(c.uid)}`, { method: "PUT", body: { groups: [...(c.groups || []), g] } }).catch((error) => toast(error.message, "error"))));
        toast(t("{count} added to {group}.", { count: picked.length, group: g }));
        ctReload();
      });
      const remove = ctButton(t("Delete"), "mt-btn", async () => {
        if (!remove.dataset.sure) { remove.dataset.sure = "1"; remove.textContent = picked.length === 1 ? t("Delete 1 contact?") : t("Delete {count} contacts?", { count: picked.length }); remove.classList.add("mt-btn--danger"); return; }
        await Promise.all(picked.map((c) => api(`/contacts/${encodeURIComponent(c.uid)}`, { method: "DELETE" }).catch((error) => toast(error.message, "error"))));
        ctState.checked.clear();
        toast(picked.length === 1 ? t("1 contact deleted.") : t("{count} contacts deleted.", { count: picked.length }));
        ctReload();
      }, "Delete");
      bulk.append(
        node("strong", "", t("{count} selected", { count: picked.length })), toGroup,
        ctButton(t("Favorite"), "mt-btn", async () => { await Promise.all(picked.filter((c) => !c.favorite).map((c) => api(`/contacts/${encodeURIComponent(c.uid)}`, { method: "PUT", body: { favorite: true } }).catch(() => {}))); ctReload(); }, "FavoriteStar"),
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
        const jump = ctButton(letter, "", () => el(`web-ct-L-${letter}`)?.scrollIntoView({ block: "start" }), null, t("Jump to {letter}", { letter }));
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
        localSetting("rmail.contacts.groups", JSON.stringify([...ctExtraGroups(), name]));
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
    document.body.appendChild(backdrop);
    first.focus();
  }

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

  // ---- notifications, shortcuts, theme -------------------------------------------

  let lastUnread = null;

  // `reload`: the open folder's message count changed (a push event).
  async function pollNewMail(reload) {
    // The stream and the unread title are about the own mailbox only.
    if (!state.token || state.shared) return;
    try {
      const data = await api("/mail/folders");
      const inbox = data.folders.find((f) => f.name === "INBOX");
      const unread = inbox ? inbox.unread : 0;
      document.title = unread ? `(${unread}) ${t("Mail")} - Rmail` : `${t("Mail")} - Rmail`;
      const grew = lastUnread !== null && unread > lastUnread;
      if ((reload || (grew && state.folder === "INBOX")) && state.offset === 0 && !el("web-search").value) loadMessages();
      if (grew) {
        loadFolders().catch(() => {});
        if (window.Notification && Notification.permission === "granted" && document.hidden) {
          new Notification(t("New mail"), { body: unread - lastUnread === 1 ? t("1 new message") : t("{count} new messages", { count: unread - lastUnread }) });
        }
      }
      lastUnread = unread;
    } catch (_) {
      // Next poll tries again.
    }
  }

  // Push: the server streams folder counts over fetch, so the token stays in
  // the Authorization header (never in a URL). Polling is the fallback and
  // runs whenever nothing (event or keepalive) arrived for a minute, for
  // example behind a proxy that buffers the stream.
  let streamSeen = 0;
  let streamAbort = null;
  let streamRetry = 0;

  async function streamMail() {
    if (!state.token || streamAbort) return;
    const abort = new AbortController();
    streamAbort = abort;
    let wait = 1000; // the server ends a stream after ten minutes: reconnect soon
    try {
      const response = await fetch("/api/v1/user/mail/events", { headers: { Authorization: `Bearer ${state.token}` }, signal: abort.signal });
      if (response.status === 401) {
        signOut(false);
        return;
      }
      if (!response.ok || !response.body) throw new Error(`events: ${response.status}`);
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let received = false;
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        // rmail sends LF; CRLF (a rewriting proxy) is read the same.
        buffer = (buffer + decoder.decode(value, { stream: true })).replace(/\r\n/g, "\n");
        for (let end = buffer.indexOf("\n\n"); end >= 0; end = buffer.indexOf("\n\n")) {
          const data = buffer.slice(0, end).split("\n").filter((line) => line.startsWith("data:")).map((line) => line.slice(5)).join("\n");
          buffer = buffer.slice(end + 2);
          // Only a whole event or keepalive counts as alive (and holds off polling).
          received = true;
          streamSeen = Date.now();
          streamRetry = 0;
          if (data) mailChanged(JSON.parse(data).folders || []);
        }
      }
      if (!received) throw new Error("events: closed");
    } catch (_) {
      // Too many streams (429), no server support, network down: back off.
      wait = Math.min(300000, 2000 * 2 ** ++streamRetry);
    } finally {
      if (streamAbort === abort) streamAbort = null;
    }
    if (state.token && !abort.signal.aborted) window.setTimeout(streamMail, wait);
  }

  // Folder counts from the stream (all of them first): refresh what changed.
  function mailChanged(folders) {
    if (state.shared) return;
    const known = new Map(state.folders.map((f) => [f.name, f]));
    const changed = folders.some((f) => !known.has(f.name) || known.get(f.name).total !== f.total || known.get(f.name).unread !== f.unread);
    // Against the list on screen, not the folder pane (another refresh may
    // have updated that first).
    const open = folders.find((f) => f.name === state.folder);
    const stale = Boolean(open && !state.search && open.total !== state.total);
    if (!changed && !stale) return;
    loadFolders().catch(() => {});
    pollNewMail(stale);
  }

  // Counts miss a change that keeps them equal (one message gone, one new in
  // the same few seconds): with a live stream the open list is still reloaded
  // every five minutes.
  let pollTicks = 0;
  window.setInterval(() => {
    if (Date.now() - streamSeen > 60000) pollNewMail();
    else if (++pollTicks % 5 === 0) pollNewMail(true);
  }, 60000);

  // Event reminders while the page is open (no server push): the next four
  // weeks are reloaded every 15 minutes, the calendar view refreshes them too.
  let reminders = [];
  let remindersLoaded = 0;
  const reminded = new Set();

  function noteReminders(events) {
    reminders = events.filter((event) => event.reminder !== null && event.reminder !== undefined);
  }

  // To Do reminders (the server also mails them from todo@<domain>).
  let taskReminders = [];
  function noteTaskReminders(tasks) {
    taskReminders = tasks.filter((task) => task.reminder && !task.completed);
  }

  async function checkReminders() {
    if (!state.token) {
      // Signed out: the next session loads its own events.
      reminders = [];
      remindersLoaded = 0;
      return;
    }
    if (Date.now() - remindersLoaded > 15 * 60000) {
      remindersLoaded = Date.now();
      const day = (offset) => new Date(Date.now() + offset * 86400000).toISOString().slice(0, 10);
      try {
        noteReminders((await api(`/calendar/events?from=${day(-1)}&to=${day(29)}`)).events);
      } catch (_) {
        // Next check tries again.
      }
      try {
        noteTaskReminders((await api("/tasks")).tasks || []);
      } catch (_) {
        // Next check tries again.
      }
    }
    const now = Date.now();
    for (const event of reminders) {
      const start = new Date(event.all_day ? `${event.start}T00:00:00` : event.start).getTime();
      const key = `${event.uid} ${event.start}`;
      // Due, and the event started at most 15 minutes ago.
      if (reminded.has(key) || Number.isNaN(start) || now < start - event.reminder * 60000 || now > start + 15 * 60000) continue;
      reminded.add(key);
      const text = `${event.summary || t("(no title)")} - ${when(event)}`;
      if (window.Notification && Notification.permission === "granted") new Notification(t("Reminder"), { body: text });
      else toast(t("Reminder: {text}", { text }));
    }
    for (const task of taskReminders) {
      const at = new Date(task.reminder).getTime();
      const key = `task ${task.uid} ${task.reminder}`;
      if (reminded.has(key) || Number.isNaN(at) || now < at || now > at + 15 * 60000) continue;
      reminded.add(key);
      const text = task.due ? t("{task} - due {date}", { task: task.summary, date: tdDueInline(task.due) }) : task.summary;
      if (window.Notification && Notification.permission === "granted") new Notification(t("To Do"), { body: text, tag: key });
      else toast(t("To Do: {text}", { text }));
    }
  }
  window.setInterval(checkReminders, 30000);

  function applyTheme() {
    const choice = localSetting("rmail.web.theme");
    const dark = choice ? choice === "dark" : window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    document.body.classList.toggle("is-dark", Boolean(dark));
  }
  applyTheme();

  function moveSelection(step) {
    const shown = conversations(visibleMessages());
    if (!shown.length) return;
    const index = shown.findIndex((group) => isListed(group[0], state.selected));
    const next = shown[Math.min(shown.length - 1, Math.max(0, index + step))];
    if (!next) return;
    if (next[0].folder) state.folder = next[0].folder; // an "All folders" result opens in its own folder
    openMessage(next[0].uid, next.map((m) => m.uid));
  }

  document.addEventListener("keydown", (event) => {
    if (!state.token || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.target.closest("input, textarea, select, [contenteditable]") || el("web-compose") || el("web-settings") || el("web-view")) return;
    const keys = {
      n: () => openCompose("new"),
      r: () => current && openCompose("reply"),
      a: () => current && openCompose("reply-all"),
      f: () => current && openCompose("forward"),
      e: () => selection().length && moveTo("Archive", t("Archived.")),
      j: () => moveSelection(1),
      k: () => moveSelection(-1),
      "/": () => el("web-search").focus(),
    };
    const run = keys[event.key];
    if (run) {
      event.preventDefault();
      run();
    }
  });

  // ---- start ---------------------------------------------------------------

  // Installable app: the worker caches only the static page and assets (sw.js).
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/web/sw.js", { scope: "/web/" }).catch(() => {});

  // The page's <title> is outside the body that i18n.js translates.
  document.title = `${t("Mail")} - Rmail`;
  // Organization name in the header (public branding endpoint).
  fetch("/api/v1/branding")
    .then((response) => (response.ok ? response.json() : null))
    .then((brand) => {
      if (brand && brand.name) {
        document.querySelector(".web-brand__name").textContent = brand.name;
        document.title = `${t("Mail")} - ${brand.name}`;
      }
    })
    .catch(() => {});

  // Maintenance banner (set in the admin center; SMTP clients get 421 meanwhile),
  // re-checked every minute and when the tab becomes visible again.
  // Only the newest check applies; an older answer that arrives late is dropped.
  let maintenanceCheck = 0;
  function checkMaintenance() {
    const check = ++maintenanceCheck;
    fetch("/api/v1/maintenance", { cache: "no-store" })
      .then((response) => (response.ok ? response.json() : null))
      .then((maintenance) => {
        if (!maintenance || check !== maintenanceCheck) return;
        let banner = el("web-maintenance");
        if (!maintenance.enabled) {
          banner?.remove();
          return;
        }
        if (!banner) {
          banner = document.createElement("div");
          banner.id = "web-maintenance";
          banner.className = "web-maintenance";
          banner.setAttribute("role", "status");
          document.querySelector(".web-topbar").after(banner);
        }
        banner.textContent = maintenance.message || t("The mail server is in maintenance. Sending from mail programs may be delayed.");
      })
      .catch(() => {});
  }
  checkMaintenance();
  window.setInterval(() => {
    if (!document.hidden) checkMaintenance();
  }, 60000);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) checkMaintenance();
  });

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
