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
    // All messages of the open conversation (delete/move act on them).
    selectedUids: [],
    unreadOnly: false,
    threads: localSetting("rmail.web.threads") === "1",
    allFolders: false,
    canned: [],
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
    const overlay = node("div", "mt-login");
    overlay.id = "web-signin";
    const brand = node("div", "mt-login__brand", "Rmail");
    brand.appendChild(node("i", "", "."));
    overlay.append(brand, node("div", "mt-login__foot", "Mail · Calendar · Contacts"));
    const panel = node("div", "mt-login__box");
    const word = node("div", "mt-login__word", "Rmail");
    word.appendChild(node("i", "", "."));
    panel.appendChild(word);
    panel.appendChild(node("h1", "", "Hello again"));
    panel.appendChild(node("p", "", "Use your mailbox address and password."));
    const form = node("form", "mt-login__fields");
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
    const passkey = node("button", "mt-btn", "Sign in with a passkey");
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
    return window.rmailPasskeys.passkeyError(error, "the mail server");
  }

  // Settings section: list, add, rename and remove the mailbox's passkeys.
  async function passkeySection() {
    const section = node("section", "web-settings__section");
    section.appendChild(node("h3", "", "Passkeys"));
    section.appendChild(
      node("p", "web-setting__hint", "Sign in with your device's screen lock or a security key instead of your password. Changing your password removes your passkeys.")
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
      if (!data.passkeys.length) list.appendChild(node("p", "web-setting__hint", "No passkeys yet."));
      for (const passkey of data.passkeys) {
        const row = node("div", "web-setting__row");
        const used = passkey.last_used_at ? `last used ${new Date(passkey.last_used_at * 1000).toLocaleString()}` : "never used";
        row.appendChild(node("span", "", `${passkey.name} (${used})`));
        const rename = node("button", "mt-icon-btn");
        rename.type = "button";
        rename.title = "Rename passkey";
        rename.setAttribute("aria-label", "Rename passkey");
        rename.appendChild(icon("Edit"));
        rename.addEventListener("click", async () => {
          const name = window.prompt("New name for this passkey", passkey.name);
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
        remove.title = "Remove passkey";
        remove.setAttribute("aria-label", "Remove passkey");
        remove.appendChild(icon("Delete"));
        remove.addEventListener("click", async () => {
          if (!window.confirm(`Remove the passkey "${passkey.name}"?`)) return;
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
    name.placeholder = "For example: Work laptop";
    section.appendChild(labelled("New passkey name ", name));
    const password = node("input", "mt-input");
    password.type = "password";
    password.autocomplete = "current-password";
    section.appendChild(labelled("Current password ", password));
    const add = node("button", "mt-btn", "Add passkey");
    add.type = "button";
    add.addEventListener("click", async () => {
      if (!name.value.trim()) {
        toast("Give the new passkey a name.", "error");
        return;
      }
      if (!password.value) {
        toast("Enter your current password to add a passkey.", "error");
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
        toast("Passkey added.");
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
    el("web-me-name").textContent = state.address || "Signed in";
    api("/mail/prefs")
      .then((prefs) => {
        state.signature = prefs.signature || "";
        state.canned = prefs.canned || [];
        if (!state.address && prefs.address) state.address = prefs.address;
        el("web-me-name").textContent = prefs.display_name || prefs.mailbox_name || state.address || "Signed in";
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

  // "INBOX.IT" -> "Inbox / IT": subfolders use "." as the separator.
  function folderLabel(name) {
    return name.split(".").map((part, i) => (i === 0 && part.toUpperCase() === "INBOX" ? "Inbox" : part)).join(" / ");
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

  async function loadFolders() {
    const data = await api("/mail/folders");
    state.folders = data.folders;
    const nav = el("web-nav");
    nav.textContent = "";
    // Standard folders always show; others when subscribed (shared with IMAP apps) or
    // holding unread mail, so folders that Sieve fileinto created are not missed.
    const shown = (folder) =>
      state.allFolders ||
      folder.subscribed ||
      folder.unread > 0 ||
      folder.name === state.folder ||
      FOLDER_ICONS[folder.name.toLowerCase()];
    const hidden = data.folders.filter((folder) => !shown(folder)).length;
    for (const folder of folderTree(data.folders)) {
      if (!shown(folder)) continue;
      const item = node("button", "web-nav__item");
      item.type = "button";
      item.dataset.folder = folder.name;
      const depth = folder.name.split(".").length - 1;
      if (depth) item.style.paddingLeft = `calc(18px + ${depth * 16}px)`;
      if (folder.name === state.folder) item.classList.add("is-selected");
      if (folder.unread > 0) item.classList.add("is-unread");
      item.appendChild(icon(FOLDER_ICONS[folder.name.toLowerCase()] || "Folder"));
      item.appendChild(node("span", "web-nav__name", depth ? folder.name.split(".").pop() : folderLabel(folder.name)));
      if (folder.unread > 0) item.appendChild(node("span", "web-nav__count", String(folder.unread)));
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
        state.allFolders ? "Show subscribed folders only" : `Show ${hidden} unsubscribed folder${hidden === 1 ? "" : "s"}`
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
    state.selectedUids = [];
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

  function visibleMessages() {
    const query = el("web-search").value.trim().toLowerCase();
    return state.messages.filter((m) => {
      if (state.unreadOnly && m.seen) return false;
      if (!query) return true;
      return `${m.from} ${m.subject} ${m.to}`.toLowerCase().includes(query);
    });
  }

  // Rows to show: one per message, or in conversation view one per thread
  // (newest message first; the server marks each message's thread).
  function conversations(messages) {
    if (!state.threads) return messages.map((m) => [m]);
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
    for (const group of conversations(shown)) {
      const message = group[0];
      const row = node("div", "web-row");
      row.setAttribute("role", "option");
      row.tabIndex = -1;
      row.dataset.uid = String(message.uid);
      if (group.some((m) => !m.seen)) row.classList.add("is-unread");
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
      if (group.some((m) => m.attachments)) flags.appendChild(Object.assign(icon("Attach"), { className: "icon icon--Attach is-attachment" }));
      if (group.some((m) => m.flagged)) flags.appendChild(icon("FlagSolid"));
      side.appendChild(flags);
      side.appendChild(node("span", "web-row__date", shortDate(message.date || message.internal_date)));
      line1.appendChild(side);
      main.appendChild(line1);
      const subjectLine = node("div", "web-row__subject", message.subject || "(no subject)");
      if (group.length > 1) subjectLine.prepend(node("span", "web-row__threadcount", String(group.length)));
      main.appendChild(subjectLine);
      row.appendChild(main);
      row.addEventListener("click", () => openMessage(message.uid, group.map((m) => m.uid)));
      row.addEventListener("contextmenu", async (event) => {
        event.preventDefault();
        const at = { x: event.clientX, y: event.clientY };
        if (state.selected !== message.uid) await openMessage(message.uid, group.map((m) => m.uid));
        moreMenu(null, at);
      });
      list.appendChild(row);
    }
    if (state.offset + pageSize() < state.total) {
      const more = node("button", "mt-btn mt-btn--link", "Load more");
      more.type = "button";
      const folder = state.folder;
      let loading = false;
      const loadMore = async () => {
        if (loading || folder !== state.folder) return;
        loading = true;
        more.textContent = "Loading…";
        const offset = state.offset + pageSize();
        const data = await api(
          `/mail/messages?folder=${encodeURIComponent(folder)}&offset=${offset}&limit=${pageSize()}`
        ).catch((error) => toast(error.message, "error"));
        if (data && folder === state.folder) {
          state.offset = offset;
          state.messages = state.messages.concat(data.messages);
          renderList();
        } else {
          loading = false;
          more.textContent = "Load more";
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
    let changed = false;
    for (const one of uids) {
      const listed = state.messages.find((m) => m.uid === one);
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
    close.title = "Back to the list";
    close.setAttribute("aria-label", "Back to the list");
    close.appendChild(icon("Close"));
    close.addEventListener("click", clearReading);
    pane.appendChild(close);
    // Oldest first, like reading a conversation.
    for (const data of all.slice().reverse()) pane.appendChild(renderMessage(data));
  }

  // iCalendar DATE / DATE-TIME (20261119T100000Z) in the reader's locale;
  // anything else is shown as sent. Times without Z are floating or TZID-bound.
  function icalTime(value) {
    const m = /^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})(Z?))?$/.exec(value);
    if (!m) return value;
    const [, y, mo, d, h, mi, s, utc] = m;
    if (h === undefined) return new Date(+y, mo - 1, +d).toLocaleDateString();
    const date = utc ? new Date(Date.UTC(+y, mo - 1, +d, +h, +mi, +s)) : new Date(+y, mo - 1, +d, +h, +mi, +s);
    return date.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  }

  // A calendar invitation: what, when, and Accept / Tentative / Decline.
  function renderInvite(data) {
    const box = node("div", "web-security web-invite");
    const query = `folder=${encodeURIComponent(data.folder)}&uid=${data.uid}`;
    const info = node("div", "web-invite__info", "Calendar invitation");
    box.appendChild(info);
    api(`/mail/invite?${query}`).then((invite) => {
      const when = invite.start ? ` · ${icalTime(invite.start)}` : "";
      const where = invite.location ? ` · ${invite.location}` : "";
      info.textContent = `Invitation: ${invite.summary || "(no title)"}${when}${where}`;
    }).catch(() => box.remove());
    for (const [partstat, label] of [["ACCEPTED", "Accept"], ["TENTATIVE", "Tentative"], ["DECLINED", "Decline"]]) {
      const button = node("button", "mt-btn", label);
      button.type = "button";
      button.addEventListener("click", async () => {
        try {
          await api("/mail/invite", { method: "POST", body: { folder: data.folder, uid: data.uid, partstat } });
          toast(`Answer sent: ${label}`);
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
    const SECURITY = {
      "pgp-signed": ["Lock", "Signed with PGP. The signature is not checked here; open the message in a PGP-capable app to verify it."],
      "smime-signed": ["Certificate", "Signed with S/MIME. The signature is not checked here; your desktop mail app verifies it."],
      "pgp-encrypted": ["Lock", "Encrypted with PGP. Open it in a mail app that has your private key (for example Thunderbird)."],
      "smime-encrypted": ["Lock", "Encrypted with S/MIME. Open it in a mail app that has your certificate."],
    };
    if (SECURITY[data.security]) {
      const [iconName, text] = SECURITY[data.security];
      const notice = node("div", "web-security");
      notice.append(icon(iconName), document.createTextNode(` ${text}`));
      reading.appendChild(notice);
    }

    if (data.invite) reading.appendChild(renderInvite(data));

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
      if (data.attachments.length > 1) {
        const all = node("button", "mt-btn", "Download all");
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
          bar.appendChild(node("span", "", "Images and external content in this message were blocked to protect your privacy."));
          const load = node("button", "mt-btn mt-btn--link", "Load images");
          load.type = "button";
          load.addEventListener("click", () => {
            remote = true;
            showBody(true);
          });
          bar.appendChild(load);
          if (data.from_address) {
            const trust = node("button", "mt-btn mt-btn--link", `Always trust ${data.from_address}`);
            trust.type = "button";
            trust.addEventListener("click", async () => {
              try {
                await api("/mail/trusted", { method: "POST", body: { sender: data.from_address, trusted: true } });
                data.trusted = true;
                remote = true;
                toast(`Images from ${data.from_address} will load.`);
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
        frame.title = "Message content";
        frame.src = data.html_view + (remote ? "&remote=1" : "");
        content.appendChild(frame);
        content.classList.add("has-frame");
      } else {
        content.classList.remove("has-frame");
        content.appendChild(node("div", "web-reading__text", data.text || "(This message has no text.)"));
      }
      if (data.text && data.html_view) {
        const toggle = node("button", "mt-btn mt-btn--link", html ? "Show plain text" : "Show formatted");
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
      state.selectedUids = [];
      clearReading();
      await Promise.all([loadMessages(), loadFolders()]);
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function selection() {
    if (state.selected === null) return [];
    return state.selectedUids.length ? state.selectedUids : [state.selected];
  }

  function copyTo() {
    const select = node("select", "mt-select");
    for (const folder of state.folders) {
      if (folder.name === state.folder) continue;
      const option = node("option", "", folderLabel(folder.name));
      option.value = folder.name;
      select.appendChild(option);
    }
    const uids = selection();
    dialog("Copy to folder", select, "Copy", async (to) => {
      try {
        await api("/mail/copy", { method: "POST", body: { folder: state.folder, uids, to } });
        toast(`Copied to ${folderLabel(to)}.`);
        loadFolders().catch(() => {});
        return true;
      } catch (error) {
        toast(error.message, "error");
        return false;
      }
    });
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
    for (const [label, run] of [["Settings", openSettings], ["Sign out", () => signOut(true)]]) {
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
    const message = state.messages.find((m) => m.uid === state.selected);
    if (!message) return;
    const menu = node("div", "mt-flyout mt-flyout--context");
    menu.id = "web-more-menu";
    const entries = [];
    if (at) {
      entries.push(
        ["Reply", () => openCompose("reply")],
        ["Reply all", () => openCompose("reply-all")],
        ["Forward", () => openCompose("forward")],
        ["Delete", () => act("/mail/delete", { folder: state.folder, uids: selection() }, "Deleted.")],
      );
    }
    entries.push(
      [message.seen ? "Mark as unread" : "Mark as read", () => setFlag("\\Seen", !message.seen)],
      [message.flagged ? "Clear flag" : "Flag", () => setFlag("\\Flagged", !message.flagged)],
      [state.folder.toLowerCase() === "junk" ? "Not junk" : "Move to Junk", () =>
        state.folder.toLowerCase() === "junk" ? moveTo("INBOX", "Moved to Inbox.") : moveTo("Junk", "Moved to Junk.")],
      ["Copy to folder…", copyTo],
    );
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
    placeMenu(menu, anchor, at, 200);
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
    if (action === "me") {
      accountMenu(target);
      return;
    }
    closeMenus();
    if (action === "compose") openCompose("new");
    else if (action === "reply" || action === "reply-all" || action === "forward") openCompose(action);
    else if (action === "delete") act("/mail/delete", { folder: state.folder, uids: selection() }, "Deleted.");
    else if (action === "archive") moveTo("Archive", "Archived.");
    else if (action === "settings") openSettings();
    else if (action === "new-folder") newFolder();
    else if (action === "clear-search") {
      el("web-search").value = "";
      el("web-search-clear").hidden = true;
      renderList();
    } else if (action === "calendar") openCalendar();
    else if (action === "people") openPeople();
    else if (action === "tasks") openTasks();
    else if (action === "unavailable") toast(`${target.dataset.feature || "This app"} is not available yet.`);
    else toast("This is not available yet.");
  });

  el("web-search").addEventListener("input", () => {
    el("web-search-clear").hidden = !el("web-search").value;
    if (!el("web-search").value) loadMessages();
    else renderList();
  });
  // Enter searches the whole folder on the server (headers and text).
  el("web-search").addEventListener("keydown", async (event) => {
    if (event.key !== "Enter" || !el("web-search").value.trim()) return;
    try {
      const data = await api(`/mail/search?folder=${encodeURIComponent(state.folder)}&q=${encodeURIComponent(el("web-search").value.trim())}`);
      state.messages = data.messages;
      state.total = data.total;
      state.offset = 0;
      const query = el("web-search").value;
      el("web-search").value = "";
      renderList();
      el("web-search").value = query;
      el("web-folder-count").textContent = data.truncated ? `${data.total} found (search stopped early, folder too large)` : `${data.total} found`;
    } catch (error) {
      toast(error.message, "error");
    }
  });

  el("web-unread-toggle").addEventListener("click", () => {
    state.unreadOnly = !state.unreadOnly;
    el("web-unread-toggle").setAttribute("aria-pressed", String(state.unreadOnly));
    renderList();
  });

  el("web-thread-toggle").addEventListener("click", () => {
    state.threads = !state.threads;
    localSetting("rmail.web.threads", state.threads ? "1" : "0");
    el("web-thread-toggle").setAttribute("aria-pressed", String(state.threads));
    openFolder(state.folder);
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
    const draft = { to: "", cc: "", subject: "", text: "", inReplyTo: "", references: "", forward: null };
    if (current && mode !== "new") {
      if (mode === "forward") {
        draft.forward = { folder: current.folder, uid: current.uid, attachments: current.attachments };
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
    close.appendChild(icon("Close"));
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
    const fromRow = node("label", "web-compose__field");
    fromRow.appendChild(node("span", "web-compose__label", "From"));
    const fromSelect = node("select", "mt-select");
    fromSelect.setAttribute("aria-label", "From");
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
    const to = field("To", draft.to);
    const cc = field("Cc", draft.cc);
    const bcc = field("Bcc", "");
    for (const input of [to, cc, bcc]) input.setAttribute("list", "web-contact-list");
    loadContacts().catch(() => {});
    const subject = field("Subject", draft.subject, " web-compose__input--subject");
    pane.appendChild(fields);

    const body = node("textarea", "web-compose__body");
    body.value = state.signature ? `

-- 
${state.signature}${draft.text}` : draft.text;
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

    // Forwarding: the original's attachments go along unless unticked.
    const keepOriginal = node("input");
    keepOriginal.type = "checkbox";
    keepOriginal.checked = true;
    if (draft.forward && draft.forward.attachments.length) {
      const original = node("div", "web-attachments");
      const label = node("label", "web-setting");
      label.append(keepOriginal, node("span", "web-setting__label", " Include the original attachments:"));
      original.appendChild(label);
      for (const attachment of draft.forward.attachments) {
        const chip = node("span", "web-attachment");
        chip.appendChild(icon("Attach"));
        chip.appendChild(node("span", "web-attachment__name", attachment.name));
        chip.appendChild(node("span", "web-attachment__size", formatSize(attachment.size)));
        original.appendChild(chip);
      }
      pane.appendChild(original);
    }

    const foot = node("footer", "web-compose__foot");
    const send = node("button", "web-send", "Send");
    send.type = "button";
    const attach = node("button", "mt-btn", "Attach");
    attach.type = "button";
    attach.addEventListener("click", () => files.click());
    const save = node("button", "mt-btn", "Save draft");
    save.type = "button";
    foot.append(send, attach, save);
    if (state.canned.length) {
      const canned = node("select", "mt-select");
      canned.setAttribute("aria-label", "Insert a canned response");
      canned.appendChild(node("option", "", "Insert canned response"));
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
        body.setRangeText(entry.text, body.selectionStart, body.selectionEnd, "end");
        body.focus();
      });
      foot.appendChild(canned);
    }
    foot.append(node("span", "web-compose__footspacer"), files);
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
        from: fromSelect.value || null,
        in_reply_to: draft.inReplyTo || null,
        references: draft.references || null,
        attachments,
        // The original goes along for its formatted (HTML) version; its attachments only when ticked.
        forward: draft.forward ? { folder: draft.forward.folder, uid: draft.forward.uid, attachments: keepOriginal.checked } : null,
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
    // Type above the quoted text and signature, not after them.
    body.setSelectionRange(0, 0);
    body.scrollTop = 0;
  }

  function closeCompose() {
    const pane = el("web-compose");
    if (pane) pane.remove();
  }

  // ---- settings: out-of-office and inbox rules -------------------------------

  async function openSettings() {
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
    panel.setAttribute("aria-label", "Settings");
    const head = node("header", "web-settings__head");
    head.appendChild(node("h2", "", "Settings"));
    const close = node("button", "mt-icon-btn");
    close.type = "button";
    close.title = "Close settings";
    close.setAttribute("aria-label", "Close settings");
    close.appendChild(icon("Close"));
    close.addEventListener("click", closeSettings);
    head.appendChild(close);
    panel.appendChild(head);
    const body = node("div", "web-settings__body");

    // Appearance and notifications
    const look = node("section", "web-settings__section");
    look.appendChild(node("h3", "", "Appearance"));
    const theme = node("div", "web-segmented");
    theme.setAttribute("role", "radiogroup");
    theme.setAttribute("aria-label", "Theme");
    const markTheme = () => {
      for (const item of theme.children) item.setAttribute("aria-checked", String((localSetting("rmail.web.theme") || "") === item.value));
    };
    for (const [value, label] of [["", "System"], ["light", "Light"], ["dark", "Dark"]]) {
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
    look.appendChild(node("span", "web-setting__label", "Theme"));
    look.appendChild(theme);
    if (window.Notification && Notification.permission !== "granted") {
      const notify = node("button", "mt-btn", "Show desktop notifications for new mail and reminders");
      notify.type = "button";
      notify.addEventListener("click", () => Notification.requestPermission());
      look.appendChild(notify);
    }
    look.appendChild(node("p", "web-setting__hint", "Shortcuts: n new, r reply, a reply all, f forward, e archive, j/k next/previous, / search, Delete delete."));
    body.appendChild(look);

    // Personal: display name, signature, password
    const prefs = await api("/mail/prefs").catch(() => ({ display_name: "", signature: "" }));
    const personal = node("section", "web-settings__section");
    personal.appendChild(node("h3", "", "Your account"));
    const displayName = node("input", "mt-input");
    displayName.value = prefs.display_name || "";
    personal.appendChild(labelled("Display name ", displayName));
    const signature = node("textarea", "mt-textarea");
    signature.rows = 4;
    signature.value = prefs.signature || "";
    signature.setAttribute("aria-label", "Signature");
    personal.appendChild(node("span", "web-setting__label", "Signature"));
    personal.appendChild(signature);
    const pgpKey = node("textarea", "mt-textarea");
    pgpKey.rows = 4;
    pgpKey.value = prefs.pgp_public_key || "";
    pgpKey.placeholder = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
    pgpKey.setAttribute("aria-label", "PGP public key");
    personal.appendChild(node("span", "web-setting__label", "PGP public key (optional)"));
    personal.appendChild(pgpKey);
    personal.appendChild(node("p", "web-setting__hint", "Sent with your mail (Autocrypt), so recipients' mail apps can encrypt replies to you. Only the public key; keep the private key in your mail app."));
    // Canned responses are part of the same preferences record.
    const cannedList = node("div", "web-rules");
    const addCanned = (entry) => {
      const row = node("div", "web-setting web-canned");
      const name = node("input", "mt-input");
      name.placeholder = "Name";
      name.maxLength = 80;
      name.value = entry.name || "";
      name.setAttribute("aria-label", "Canned response name");
      const text = node("textarea", "mt-textarea");
      text.rows = 3;
      text.maxLength = 8000;
      text.value = entry.text || "";
      text.setAttribute("aria-label", "Canned response text");
      const remove = node("button", "mt-icon-btn");
      remove.type = "button";
      remove.title = "Remove canned response";
      remove.setAttribute("aria-label", "Remove canned response");
      remove.appendChild(icon("Delete"));
      remove.addEventListener("click", () => row.remove());
      row.append(name, text, remove);
      row.read = () => ({ name: name.value.trim(), text: text.value });
      cannedList.appendChild(row);
    };
    for (const entry of prefs.canned || []) addCanned(entry);
    const savePrefs = node("button", "mt-btn mt-btn--primary", "Save account settings");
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
        el("web-me-name").textContent = displayName.value.trim() || prefs.mailbox_name || state.address || "Signed in";
        toast("Saved.");
      } catch (error) {
        toast(error.message, "error");
      }
    };
    savePrefs.addEventListener("click", saveAccount);
    displayName.addEventListener("change", saveAccount);
    signature.addEventListener("change", saveAccount);
    personal.appendChild(node("span", "web-setting__label", "Canned responses"));
    personal.appendChild(cannedList);
    const newCanned = node("button", "mt-btn", "Add canned response");
    newCanned.type = "button";
    newCanned.addEventListener("click", () => addCanned({}));
    personal.appendChild(newCanned);
    personal.appendChild(node("p", "web-setting__hint", "Insert them while writing from the list next to Send."));
    personal.appendChild(savePrefs);
    // Senders whose messages load remote images ("Always trust" in a message).
    personal.appendChild(node("span", "web-setting__label", "Trusted senders"));
    const trusted = node("div", "web-trusted");
    const renderTrusted = (list) => {
      trusted.textContent = "";
      if (!list.length) trusted.appendChild(node("p", "web-setting__hint", "None yet. Use “Always trust” above a message to add one."));
      for (const sender of list) {
        const row = node("div", "web-trusted__row");
        row.appendChild(node("span", "", sender));
        const remove = node("button", "mt-btn mt-btn--link", "Remove");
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
    personal.append(labelled("Current password ", currentPassword), labelled("New password (12+ characters) ", newPassword));
    const changePassword = node("button", "mt-btn", "Change password");
    changePassword.type = "button";
    changePassword.addEventListener("click", async () => {
      try {
        await api("/password", { method: "POST", body: { current: currentPassword.value, new: newPassword.value } });
        currentPassword.value = "";
        newPassword.value = "";
        toast("Password changed. Update it in your other mail apps too.");
      } catch (error) {
        toast(error.message, "error");
      }
    });
    personal.appendChild(changePassword);
    body.appendChild(personal);
    body.appendChild(await passkeySection());

    if (!data) {
      body.appendChild(node("p", "web-setting__hint", `Automatic replies and filters are not available: ${filterError}`));
      mountSettings(panel, body);
      return;
    }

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
    const actionOptions = [["move", "Move to folder"], ["copy", "Copy to folder"], ["delete", "Delete"], ["forward", "Forward to"]];
    const spamRow = node("label", "web-setting");
    const spamToJunk = node("input");
    spamToJunk.type = "checkbox";
    spamToJunk.checked = Boolean(data.spam_to_junk);
    spamRow.append(spamToJunk, node("span", "web-setting__label", " Move mail marked as spam to Junk"));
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
        spam_to_junk: spamToJunk.checked,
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

    // Advanced: the Sieve script itself.
    const raw = node("section", "web-settings__section");
    raw.appendChild(node("h3", "", "Filter script (Sieve)"));
    raw.appendChild(
      node("p", "web-setting__hint", "For people who write Sieve themselves. Saving the script replaces the automatic replies and rules above, and saving those replaces this script.")
    );
    const script = node("textarea", "mt-textarea web-sieve");
    script.rows = 12;
    script.spellcheck = false;
    script.value = data.script || "";
    script.setAttribute("aria-label", "Sieve script");
    raw.appendChild(script);
    const saveScript = node("button", "mt-btn", "Save script");
    saveScript.type = "button";
    saveScript.addEventListener("click", async () => {
      try {
        await api("/mail/sieve", { method: "PUT", body: { script: script.value } });
        toast(script.value.trim() ? "Script saved." : "Script removed.");
        closeSettings();
      } catch (error) {
        toast(error.message, "error");
      }
    });
    raw.appendChild(saveScript);
    body.appendChild(raw);
    mountSettings(panel, body);
  }

  // Settings opens as a centered window: one topic at a time, picked from the menu on the left.
  function mountSettings(panel, body) {
    const nav = node("nav", "web-settings__nav");
    nav.setAttribute("aria-label", "Settings topics");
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
      if (/^(Save|Change password)/.test(button.textContent)) button.classList.add("mt-btn--primary");
    }
    document.body.appendChild(backdrop);
    if (sections.length) show(0);
    (nav.firstChild || panel.querySelector("button")).focus();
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
    const cancel = node("button", "mt-btn", "Cancel");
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
    askText(parent ? `New subfolder of ${folderLabel(parent)}` : "New folder", "", "Create", (name) =>
      folderAction("/mail/folders", { name: folderPath(parent, name) }, "Folder created."));
  }

  function folderMenu(anchor, name = state.folder, at) {
    closeMenus();
    const menu = node("div", "mt-flyout mt-flyout--context");
    menu.id = "web-more-menu";
    const folder = findFolder(name) || { name, subscribed: true };
    const entries = [["New subfolder", () => newFolder(folder.name)]];
    if (folder.name.toUpperCase() !== "INBOX") entries.push(
      [folder.subscribed ? "Unsubscribe" : "Subscribe", async () => {
        if (await folderAction("/mail/folders/subscribe", { name: folder.name, subscribed: !folder.subscribed },
          folder.subscribed ? "Unsubscribed. Mail apps hide the folder." : "Subscribed.")) {
          renderList();
        }
      }],
      ["Rename folder", () =>
        askText("Rename folder", folder.name, "Rename", async (to) => {
          to = folderPath("", to);
          const ok = await folderAction("/mail/folders/rename", { from: folder.name, to }, "Folder renamed.");
          if (ok && folder.name === state.folder) openFolder(to);
          return ok;
        })],
      ["Delete folder", () =>
        askText(`Type ${folderLabel(folder.name)} to delete the folder and its messages`, "", "Delete", async (typed) => {
          if (typed !== folder.name && typed !== folderLabel(folder.name)) {
            toast("The name does not match.", "error");
            return false;
          }
          const ok = await folderAction("/mail/folders/delete", { name: folder.name }, "Folder deleted.");
          if (ok && folder.name === state.folder) openFolder("INBOX");
          return ok;
        })],
    );
    if (["trash", "junk"].includes(folder.name.toLowerCase())) {
      entries.unshift(["Empty folder", () =>
        dialog(`Empty ${folder.name}`, node("p", "", "All messages in this folder are deleted for good."), "Empty", async () => {
          const ok = await folderAction("/mail/folders/empty", { name: folder.name }, "Folder emptied.");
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
    return view;
  }

  function labelled(label, control) {
    const row = node("label", "web-setting");
    row.append(node("span", "web-setting__label", label), control);
    return row;
  }

  function when(event) {
    if (event.all_day) return new Date(`${event.start}T00:00:00`).toLocaleDateString();
    const start = new Date(event.start);
    if (Number.isNaN(start.getTime())) return event.start;
    return start.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  }

  const REMINDERS = [
    ["", "No reminder"],
    ["0", "At start"],
    ["5", "5 minutes before"],
    ["15", "15 minutes before"],
    ["30", "30 minutes before"],
    ["60", "1 hour before"],
    ["1440", "1 day before"],
  ];

  // Reminder choice (minutes before start); keeps an uncommon value set elsewhere.
  function reminderSelect(minutes) {
    const select = node("select", "mt-input");
    const current = minutes === null || minutes === undefined ? "" : String(minutes);
    const choices = REMINDERS.some(([value]) => value === current) ? REMINDERS : REMINDERS.concat([[current, `${current} minutes before`]]);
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
    addOptions(freq, [["none", "Does not repeat"], ["daily", "Daily"], ["weekly", "Weekly"], ["monthly", "Monthly"], ["yearly", "Yearly"]]);
    if (current.freq === "custom") addOptions(freq, [["custom", "Custom (set in another app)"]]);
    freq.value = current.freq;
    const ends = node("select", "mt-input");
    ends.setAttribute("aria-label", "Repeat ends");
    addOptions(ends, [["never", "Never"], ["until", "On date"], ["count", "After a number of times"]]);
    ends.value = current.until ? "until" : current.count ? "count" : "never";
    const until = node("input", "mt-input");
    until.type = "date";
    until.value = current.until || "";
    until.setAttribute("aria-label", "Last day");
    const count = node("input", "mt-input");
    count.type = "number";
    count.min = "1";
    count.max = "1000";
    count.value = String(current.count || 10);
    count.setAttribute("aria-label", "Number of times");
    const end = node("span", "web-event__repeat-end");
    end.append(ends, until, count);
    const controls = {
      rows: [labelled("Repeat ", freq), labelled("Repeat ends ", end)],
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

  async function openCalendar() {
    const view = showView("calendar");
    view.appendChild(node("h1", "web-view__title", "Calendar"));
    const back = node("button", "mt-btn", "Back to mail");
    back.type = "button";
    back.addEventListener("click", () => showView("mail"));
    view.appendChild(back);

    const today = new Date();
    const from = today.toISOString().slice(0, 10);
    const until = new Date(today.getTime() + 60 * 86400000).toISOString().slice(0, 10);
    const agenda = node("section", "web-settings__section");
    agenda.appendChild(node("h3", "", "Next 60 days"));
    try {
      const data = await api(`/calendar/events?from=${from}&to=${until}`);
      noteReminders(data.events);
      if (!data.events.length) agenda.appendChild(node("p", "web-setting__hint", "No events."));
      for (const event of data.events) {
        const row = node("div", "web-event");
        row.appendChild(node("strong", "", event.summary || "(no title)"));
        row.appendChild(node("span", "web-event__when", ` ${when(event)}${event.recurring ? " (repeats)" : ""}`));
        if (event.location) row.appendChild(node("span", "web-event__where", ` - ${event.location}`));
        if (event.owner !== state.address && state.address) row.appendChild(node("span", "web-event__where", ` (${event.owner})`));
        if (!state.address || event.owner === state.address) {
          const reminder = reminderSelect(event.reminder);
          reminder.title = "Reminder";
          reminder.setAttribute("aria-label", "Reminder");
          reminder.addEventListener("change", async () => {
            try {
              await api(`/calendar/events/${encodeURIComponent(event.uid)}`, { method: "PUT", body: { reminder: reminderValue(reminder) } });
              toast("Reminder saved.");
              openCalendar();
            } catch (error) {
              toast(error.message, "error");
            }
          });
          row.appendChild(reminder);
          // Every occurrence carries the series uid, so this edits the one file.
          // Meetings change through their organiser (iTIP), not here.
          const repeatButton = node("button", "mt-icon-btn");
          repeatButton.type = "button";
          repeatButton.title = "Change repeat";
          repeatButton.setAttribute("aria-label", "Change repeat");
          repeatButton.setAttribute("aria-expanded", "false");
          repeatButton.appendChild(icon("Sync"));
          repeatButton.addEventListener("click", () => {
            const open = row.querySelector(".web-event__edit");
            repeatButton.setAttribute("aria-expanded", String(!open));
            if (open) {
              open.remove();
              return;
            }
            const edit = node("div", "web-event__edit");
            const repeat = repeatControls(event.repeat);
            edit.append(...repeat.rows);
            if (event.repeat) edit.appendChild(node("p", "web-setting__hint", "Changes apply to every occurrence in the series."));
            const save = node("button", "mt-btn mt-btn--primary", "Save repeat");
            save.type = "button";
            save.addEventListener("click", async () => {
              const begins = new Date(event.all_day ? `${event.start}T00:00:00` : event.start);
              const value = repeat.value(event.all_day ? null : wallTime(begins).slice(11));
              if (!repeat.changed || !value) {
                edit.remove();
                repeatButton.setAttribute("aria-expanded", "false");
                return;
              }
              try {
                const body = { repeat: value };
                // A one-off stored in UTC moves to this browser's zone when it starts repeating.
                if (!event.all_day && event.start.endsWith("Z") && browserZone()) {
                  Object.assign(body, { zone: browserZone(), start: wallTime(begins), end: event.end ? wallTime(new Date(event.end)) : undefined });
                }
                await api(`/calendar/events/${encodeURIComponent(event.uid)}`, { method: "PUT", body });
                toast("Repeat saved.");
                openCalendar();
              } catch (error) {
                toast(error.message, "error");
              }
            });
            edit.appendChild(save);
            row.appendChild(edit);
          });
          if (!event.scheduled) row.appendChild(repeatButton);
          const remove = node("button", "mt-icon-btn");
          remove.type = "button";
          remove.title = "Delete event";
          remove.setAttribute("aria-label", "Delete event");
          remove.appendChild(icon("Delete"));
          remove.addEventListener("click", async () => {
            try {
              await api(`/calendar/events/${encodeURIComponent(event.uid)}`, { method: "DELETE" });
              openCalendar();
            } catch (error) {
              toast(error.message, "error");
            }
          });
          row.appendChild(remove);
        }
        agenda.appendChild(row);
      }
    } catch (error) {
      toast(error.message, "error");
    }
    view.appendChild(agenda);

    // New event
    const form = node("section", "web-settings__section");
    form.appendChild(node("h3", "", "New event"));
    const title = node("input", "mt-input");
    const allDay = node("input");
    allDay.type = "checkbox";
    const start = node("input", "mt-input");
    start.type = "datetime-local";
    const end = node("input", "mt-input");
    end.type = "datetime-local";
    const location = node("input", "mt-input");
    const reminder = reminderSelect(null);
    const repeat = repeatControls(null);
    allDay.addEventListener("change", () => {
      start.type = allDay.checked ? "date" : "datetime-local";
      end.type = allDay.checked ? "date" : "datetime-local";
    });
    form.append(
      labelled("Title ", title),
      labelled("All day ", allDay),
      labelled("Starts ", start),
      labelled("Ends ", end),
      labelled("Location ", location),
      labelled("Reminder ", reminder),
      ...repeat.rows
    );
    const add = node("button", "mt-btn mt-btn--primary", "Add event");
    add.type = "button";
    add.addEventListener("click", async () => {
      if (!title.value.trim() || !start.value) {
        toast("Enter a title and a start.", "error");
        return;
      }
      const series = repeat.value(allDay.checked ? null : `${start.value.slice(11, 16)}:00`);
      // A timed series is stored in this browser's zone (wall-clock times), so
      // it keeps its local time across daylight saving changes.
      const zone = !allDay.checked && series.freq !== "none" ? browserZone() : "";
      const iso = (value) => (allDay.checked || zone ? value : new Date(value).toISOString());
      try {
        await api("/calendar/events", {
          method: "POST",
          body: {
            summary: title.value.trim(),
            start: iso(start.value),
            end: end.value ? iso(end.value) : null,
            all_day: allDay.checked,
            location: location.value.trim(),
            reminder: reminderValue(reminder),
            repeat: series,
            zone: zone || undefined,
          },
        });
        toast("Event added.");
        openCalendar();
      } catch (error) {
        toast(error.message, "error");
      }
    });
    form.appendChild(add);
    view.appendChild(form);

    // Sharing
    const sharing = node("section", "web-settings__section");
    sharing.appendChild(node("h3", "", "Share my calendar"));
    sharing.appendChild(node("p", "web-setting__hint", "People you share with see your calendar in their web mail and calendar apps. One address per line; add \" edit\" to let them change events."));
    const list = node("textarea", "mt-textarea");
    list.rows = 4;
    try {
      const data = await api("/calendar/shares");
      list.value = data.shares.map((s) => `${s.address}${s.write ? " edit" : ""}`).join("\n");
    } catch (_) {
      // Shown empty; saving reports the problem.
    }
    sharing.appendChild(list);
    const saveShares = node("button", "mt-btn", "Save sharing");
    saveShares.type = "button";
    saveShares.addEventListener("click", async () => {
      const shares = list.value
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line) => {
          const [address, mode] = line.split(/\s+/);
          return { address, write: mode === "edit" };
        });
      try {
        await api("/calendar/shares", { method: "PUT", body: { shares } });
        toast("Sharing saved.");
      } catch (error) {
        toast(error.message, "error");
      }
    });
    sharing.appendChild(saveShares);
    sharing.appendChild(
      node("p", "web-setting__hint", `Calendar apps: CalDAV / CardDAV at ${window.location.origin}/dav/ with your mailbox address and password.`)
    );
    view.appendChild(sharing);
  }

  async function loadContacts() {
    const data = await api("/contacts");
    contactsCache = data.contacts;
    let list = el("web-contact-list");
    if (!list) {
      list = node("datalist");
      list.id = "web-contact-list";
      document.body.appendChild(list);
    }
    list.textContent = "";
    for (const contact of contactsCache) {
      if (!contact.email) continue;
      const option = node("option");
      option.value = contact.name ? `${contact.name} <${contact.email}>` : contact.email;
      list.appendChild(option);
    }
    return contactsCache;
  }

  async function openTasks() {
    const view = showView("tasks");
    view.appendChild(node("h1", "web-view__title", "To Do"));
    const back = node("button", "mt-btn", "Back to mail");
    back.type = "button";
    back.addEventListener("click", () => showView("mail"));
    view.appendChild(back);
    const form = node("section", "web-settings__section");
    const summary = node("input", "mt-input");
    summary.placeholder = "Add a task";
    summary.setAttribute("aria-label", "New task");
    const due = node("input", "mt-input");
    due.type = "date";
    due.setAttribute("aria-label", "Due date");
    const add = node("button", "mt-btn mt-btn--primary", "Add");
    add.type = "button";
    const create = async () => {
      if (!summary.value.trim()) return;
      try {
        await api("/tasks", { method: "POST", body: { summary: summary.value.trim(), due: due.value || null } });
        openTasks();
      } catch (error) {
        toast(error.message, "error");
      }
    };
    add.addEventListener("click", create);
    summary.addEventListener("keydown", (event) => {
      if (event.key === "Enter") create();
    });
    form.append(summary, due, add);
    view.appendChild(form);
    const list = node("section", "web-settings__section");
    try {
      const data = await api("/tasks");
      const tasks = data.tasks || [];
      if (!tasks.length) list.appendChild(node("p", "web-setting__hint", "Nothing to do. Tasks also sync to calendar apps (CalDAV list \"tasks\")."));
      for (const task of tasks) {
        const row = node("div", task.completed ? "web-event web-task--done" : "web-event");
        const done = node("input");
        done.type = "checkbox";
        done.checked = task.completed;
        done.setAttribute("aria-label", task.completed ? "Mark as not done" : "Mark as done");
        done.addEventListener("change", async () => {
          try {
            await api(`/tasks/${encodeURIComponent(task.uid)}`, { method: "PUT", body: { completed: done.checked } });
            openTasks();
          } catch (error) {
            toast(error.message, "error");
          }
        });
        row.append(done, node("strong", "", ` ${task.summary}`));
        if (task.due) row.appendChild(node("span", "web-event__when", ` due ${task.due.slice(0, 10)}`));
        const remove = node("button", "mt-icon-btn");
        remove.type = "button";
        remove.title = "Delete task";
        remove.setAttribute("aria-label", "Delete task");
        remove.appendChild(icon("Delete"));
        remove.addEventListener("click", async () => {
          try {
            await api(`/tasks/${encodeURIComponent(task.uid)}`, { method: "DELETE" });
            openTasks();
          } catch (error) {
            toast(error.message, "error");
          }
        });
        row.appendChild(remove);
        list.appendChild(row);
      }
    } catch (error) {
      toast(error.message, "error");
    }
    view.appendChild(list);
    summary.focus();
  }

  function groupsFrom(text) {
    return text.split(",").map((g) => g.trim()).filter(Boolean);
  }

  function writeTo(addresses) {
    showView("mail");
    openCompose("new");
    const to = document.querySelector("#web-compose .web-compose__input");
    if (to) to.value = addresses.join(", ");
  }

  let peopleGroup = "";

  async function openPeople() {
    const view = showView("people");
    view.appendChild(node("h1", "web-view__title", "People"));
    const back = node("button", "mt-btn", "Back to mail");
    back.type = "button";
    back.addEventListener("click", () => showView("mail"));
    view.appendChild(back);

    // Groups, import and export
    const tools = node("section", "web-settings__section");
    const groupFilter = node("select", "mt-select");
    tools.appendChild(labelled("Group ", groupFilter));
    const writeGroup = node("button", "mt-btn", "Write to group");
    writeGroup.type = "button";
    const exportVcf = node("button", "mt-btn", "Export .vcf");
    exportVcf.type = "button";
    exportVcf.addEventListener("click", () =>
      download(null, { name: peopleGroup ? `${peopleGroup}.vcf` : "contacts.vcf" },
        `/contacts/export${peopleGroup ? `?group=${encodeURIComponent(peopleGroup)}` : ""}`)
    );
    const importFile = node("input");
    importFile.type = "file";
    importFile.accept = ".vcf,text/vcard";
    importFile.hidden = true;
    importFile.addEventListener("change", async () => {
      const file = importFile.files[0];
      if (!file) return;
      if (file.size > 4 * 1024 * 1024) {
        toast("The file is larger than 4 MB.", "error");
        return;
      }
      try {
        const result = await api("/contacts/import", { method: "POST", body: { vcf: await file.text() } });
        toast(`Imported ${result.imported} contact(s)${result.skipped ? `, skipped ${result.skipped}` : ""}.`);
        openPeople();
      } catch (error) {
        toast(error.message, "error");
      }
    });
    const importVcf = node("button", "mt-btn", "Import .vcf");
    importVcf.type = "button";
    importVcf.addEventListener("click", () => importFile.click());
    tools.append(writeGroup, importVcf, exportVcf, importFile);
    view.appendChild(tools);

    const section = node("section", "web-settings__section");
    try {
      const all = await loadContacts();
      const groups = [...new Set(all.flatMap((c) => c.groups || []))].sort((a, b) => a.localeCompare(b));
      if (!groups.includes(peopleGroup)) peopleGroup = "";
      for (const [value, label] of [["", "All contacts"], ...groups.map((g) => [g, g])]) {
        const option = node("option", "", label);
        option.value = value;
        option.selected = value === peopleGroup;
        groupFilter.appendChild(option);
      }
      groupFilter.addEventListener("change", () => {
        peopleGroup = groupFilter.value;
        openPeople();
      });
      const contacts = peopleGroup ? all.filter((c) => (c.groups || []).includes(peopleGroup)) : all;
      const emails = contacts.map((c) => c.email).filter(Boolean);
      writeGroup.disabled = !peopleGroup || !emails.length;
      writeGroup.addEventListener("click", () => writeTo(emails));
      if (!contacts.length) section.appendChild(node("p", "web-setting__hint", "No contacts yet."));
      for (const contact of contacts) {
        const row = node("div", "web-event");
        row.appendChild(node("strong", "", contact.name));
        if (contact.email) row.appendChild(node("span", "web-event__when", ` ${contact.email}`));
        if (contact.phone) row.appendChild(node("span", "web-event__where", ` ${contact.phone}`));
        if (contact.org) row.appendChild(node("span", "web-event__where", ` - ${contact.org}`));
        if ((contact.groups || []).length) row.appendChild(node("span", "web-event__where", ` [${contact.groups.join(", ")}]`));
        const editGroups = node("button", "mt-icon-btn");
        editGroups.type = "button";
        editGroups.title = "Edit groups";
        editGroups.setAttribute("aria-label", "Edit groups");
        editGroups.appendChild(icon("Group"));
        editGroups.addEventListener("click", () => {
          const field = node("input", "mt-input");
          field.value = (contact.groups || []).join(", ");
          field.placeholder = "Family, Team";
          // Empty clears the groups.
          dialog(`Groups of ${contact.name} (comma-separated)`, field, "Save", async () => {
            try {
              await api(`/contacts/${encodeURIComponent(contact.uid)}`, { method: "PUT", body: { groups: groupsFrom(field.value) } });
              openPeople();
              return true;
            } catch (error) {
              toast(error.message, "error");
              return false;
            }
          }, true);
        });
        row.appendChild(editGroups);
        const write = node("button", "mt-icon-btn");
        write.type = "button";
        write.title = "Write an email";
        write.setAttribute("aria-label", "Write an email");
        write.appendChild(icon("Mail"));
        write.disabled = !contact.email;
        write.addEventListener("click", () => writeTo([contact.email]));
        const remove = node("button", "mt-icon-btn");
        remove.type = "button";
        remove.title = "Delete contact";
        remove.setAttribute("aria-label", "Delete contact");
        remove.appendChild(icon("Delete"));
        remove.addEventListener("click", async () => {
          try {
            await api(`/contacts/${encodeURIComponent(contact.uid)}`, { method: "DELETE" });
            openPeople();
          } catch (error) {
            toast(error.message, "error");
          }
        });
        row.append(write, remove);
        section.appendChild(row);
      }
    } catch (error) {
      toast(error.message, "error");
    }
    view.appendChild(section);
    const form = node("section", "web-settings__section");
    form.appendChild(node("h3", "", "New contact"));
    const name = node("input", "mt-input");
    const email = node("input", "mt-input");
    email.type = "email";
    const phone = node("input", "mt-input");
    const org = node("input", "mt-input");
    const groupsInput = node("input", "mt-input");
    groupsInput.placeholder = "Family, Team";
    groupsInput.value = peopleGroup;
    form.append(
      labelled("Name ", name),
      labelled("Email ", email),
      labelled("Phone ", phone),
      labelled("Company ", org),
      labelled("Groups ", groupsInput)
    );
    const add = node("button", "mt-btn mt-btn--primary", "Add contact");
    add.type = "button";
    add.addEventListener("click", async () => {
      try {
        await api("/contacts", {
          method: "POST",
          body: { name: name.value.trim(), email: email.value.trim(), phone: phone.value.trim(), org: org.value.trim(), groups: groupsFrom(groupsInput.value) },
        });
        toast("Contact added.");
        openPeople();
      } catch (error) {
        toast(error.message, "error");
      }
    });
    form.appendChild(add);
    view.appendChild(form);
  }

  // ---- notifications, shortcuts, theme -------------------------------------------

  let lastUnread = null;

  async function pollNewMail() {
    if (!state.token) return;
    try {
      const data = await api("/mail/folders");
      const inbox = data.folders.find((f) => f.name === "INBOX");
      const unread = inbox ? inbox.unread : 0;
      document.title = unread ? `(${unread}) Mail - Rmail` : "Mail - Rmail";
      if (lastUnread !== null && unread > lastUnread) {
        if (state.folder === "INBOX" && state.offset === 0 && !el("web-search").value) loadMessages();
        loadFolders().catch(() => {});
        if (window.Notification && Notification.permission === "granted" && document.hidden) {
          new Notification("New mail", { body: `${unread - lastUnread} new message(s)` });
        }
      }
      lastUnread = unread;
    } catch (_) {
      // Next poll tries again.
    }
  }
  window.setInterval(pollNewMail, 60000);

  // Event reminders while the page is open (no server push): the next four
  // weeks are reloaded every 15 minutes, the calendar view refreshes them too.
  let reminders = [];
  let remindersLoaded = 0;
  const reminded = new Set();

  function noteReminders(events) {
    reminders = events.filter((event) => event.reminder !== null && event.reminder !== undefined);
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
    }
    const now = Date.now();
    for (const event of reminders) {
      const start = new Date(event.all_day ? `${event.start}T00:00:00` : event.start).getTime();
      const key = `${event.uid} ${event.start}`;
      // Due, and the event started at most 15 minutes ago.
      if (reminded.has(key) || Number.isNaN(start) || now < start - event.reminder * 60000 || now > start + 15 * 60000) continue;
      reminded.add(key);
      const text = `${event.summary || "(no title)"} - ${when(event)}`;
      if (window.Notification && Notification.permission === "granted") new Notification("Reminder", { body: text });
      else toast(`Reminder: ${text}`);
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
    const index = shown.findIndex((group) => group[0].uid === state.selected);
    const next = shown[Math.min(shown.length - 1, Math.max(0, index + step))];
    if (next) openMessage(next[0].uid, next.map((m) => m.uid));
  }

  document.addEventListener("keydown", (event) => {
    if (!state.token || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.target.closest("input, textarea, select") || el("web-compose") || el("web-settings")) return;
    const keys = {
      n: () => openCompose("new"),
      r: () => current && openCompose("reply"),
      a: () => current && openCompose("reply-all"),
      f: () => current && openCompose("forward"),
      e: () => state.selected !== null && moveTo("Archive", "Archived."),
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
