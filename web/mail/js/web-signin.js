// Rmail web client: signin. An ES module; web.js loads every module, then starts them.
import { LOCALE, api, el, flushUserSettings, hooks, icon, node, shared, state, storage, t, toast } from "/assets/web-core.js";
import { loadFolders, renderFolders } from "/assets/web-folders.js";
import { openFolder, renderList } from "/assets/web-list.js";
import { clearReading } from "/assets/web-reader.js";
import { labelled, showView } from "/assets/web-calendar.js";
import { tdState } from "/assets/web-todo.js";
import { streamAbort, streamMail } from "/assets/web-shell.js";
// ---- sign-in -------------------------------------------------------------

export function showSignIn() {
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
  try {
    if (window.sessionStorage.getItem(UNCONFIRMED_KEY)) {
      window.sessionStorage.removeItem(UNCONFIRMED_KEY);
      toast(t("Signed out here, but the server did not confirm it. The session may stay valid until it expires."), "error", null, 15000);
    }
  } catch (_) {
    // Blocked storage: no flag was kept.
  }
}

// Set by a sign-out the server did not confirm; the sign-in screen after the reload says so.
const UNCONFIRMED_KEY = "rmail.web.signout-unconfirmed";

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

export function deviceSetupSection(onAppPassword) {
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
// Signed-in webmail sessions: where, since when, last use; end one or all others.
export function sessionSection() {
  const section = node("section", "web-settings__section");
  section.appendChild(node("h3", "", t("Signed-in sessions")));
  section.appendChild(node("p", "web-setting__hint", t("Browsers signed in to this webmail. Mail apps with a saved password are not listed.")));
  const list = node("div", "");
  section.appendChild(list);
  const others = node("button", "mt-btn", t("Sign out everywhere else"));
  others.type = "button";
  others.addEventListener("click", async () => {
    try {
      await api("/sessions/revoke-others", { method: "POST" });
      toast(t("Signed out everywhere else."));
      render();
    } catch (error) {
      toast(error.message, "error");
    }
  });
  section.appendChild(others);
  const render = async () => {
    list.textContent = "";
    let data;
    try {
      data = await api("/sessions");
    } catch (error) {
      list.appendChild(node("p", "web-setting__hint", error.message));
      return;
    }
    others.disabled = data.sessions.length < 2;
    for (const entry of data.sessions) {
      const row = node("div", "web-setting__row");
      const when = new Date(entry.last_seen * 1000).toLocaleString(LOCALE);
      const how = entry.method.startsWith("admin:")
        ? t("admin {name}", { name: entry.method.slice(6) })
        : entry.method === "passkey" ? t("passkey") : t("password");
      const where = [entry.agent || t("Unknown browser"), entry.ip].filter(Boolean).join(" · ");
      const text = `${where} (${how}, ${t("last active {when}", { when })})`;
      row.appendChild(node("span", "", entry.current ? `${text} · ${t("This session")}` : text));
      if (!entry.current) {
        const end = node("button", "mt-btn", t("Sign out"));
        end.type = "button";
        end.addEventListener("click", async () => {
          try {
            await api(`/sessions/${encodeURIComponent(entry.id)}`, { method: "DELETE" });
            render();
          } catch (error) {
            toast(error.message, "error");
          }
        });
        row.appendChild(end);
      }
      list.appendChild(row);
    }
  };
  render();
  return section;
}

export async function appPasswordSection() {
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
export async function passkeySection() {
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

// The admin of an admin "sign in as" session, kept for reloads of this tab
// (same lifetime as the token in sessionStorage).
const IMPERSONATED_KEY = "rmail.web.impersonated";
export function savedImpersonation() {
  try {
    return window.sessionStorage.getItem(IMPERSONATED_KEY);
  } catch (_) {
    return null;
  }
}
function saveImpersonation(admin) {
  try {
    if (admin) window.sessionStorage.setItem(IMPERSONATED_KEY, admin);
    else window.sessionStorage.removeItem(IMPERSONATED_KEY);
  } catch (_) {
    // Blocked storage: the banner lasts for this page only.
  }
}

// `impersonatedBy`: the admin from the sign-in answer, so the banner never
// waits for (or depends on) /mail/prefs.
export function startSession(token, address, impersonatedBy) {
  const previous = state.address;
  storage("set", token);
  if (address) storage("set-address", address);
  saveImpersonation(impersonatedBy || null);
  // Someone else after an expired session: nothing of the last user (an open
  // draft, a view, a list choice) may reach the new mailbox. The draft is
  // dropped before the new token is in use, so no save sends it with it.
  if (previous && address && previous.toLowerCase() !== address.toLowerCase()) {
    dropPreviousUser();
    // A fresh page when the saved token signs them in again.
    if (storage("get") === token) return window.location.reload();
  }
  state.token = token;
  state.address = address || "";
  state.impersonatedBy = impersonatedBy || null;
  flushUserSettings();
  const overlay = el("web-signin");
  if (overlay) overlay.remove();
  document.body.classList.add("web--in");
  el("web-me-name").textContent = state.address || t("Signed in");
  showImpersonation(state.impersonatedBy);
  loadPrefs(token, 0);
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

// The last user's draft, views and per-user choices, gone from this page.
function dropPreviousUser() {
  const pane = el("web-compose");
  if (pane) {
    if (pane.cleanup) pane.cleanup();
    pane.remove();
  }
  el("web-settings")?.remove();
  el("web-dialog-host").textContent = "";
  showView("mail");
  tdState.list = "myday";
  state.folder = "INBOX";
  state.search = null;
}

// Preferences of `token`'s session; an answer that arrives after that
// session ended is dropped. Retried a few times when it fails.
function loadPrefs(token, attempt) {
  api("/mail/prefs")
    .then((prefs) => {
      if (state.token !== token) return;
      state.signature = prefs.signature || "";
      state.canned = prefs.canned || [];
      state.labelColors = prefs.label_colors || {};
      state.folderStyles = prefs.folder_styles || {};
      state.folderPolicies = prefs.folder_policies || {};
      if (state.folders.length) renderFolders();
      if (state.messages.length) renderList();
      if (!state.address && prefs.address) {
        state.address = prefs.address;
        storage("set-address", prefs.address);
        flushUserSettings();
      }
      el("web-me-name").textContent = prefs.display_name || prefs.mailbox_name || state.address || t("Signed in");
      if (prefs.impersonated_by) {
        state.impersonatedBy = prefs.impersonated_by;
        saveImpersonation(state.impersonatedBy);
      }
      // Again: the banner names the address, which a restored session learns here.
      showImpersonation(state.impersonatedBy);
    })
    .catch(() => {
      if (state.token === token && attempt < 3) window.setTimeout(() => loadPrefs(token, attempt + 1), 5000);
    });
}

// An admin signed in as this user: a red banner for the whole session.
function showImpersonation(admin) {
  document.getElementById("web-impersonation")?.remove();
  if (!admin) return;
  const banner = node("div", "web-impersonation");
  banner.id = "web-impersonation";
  banner.setAttribute("role", "alert");
  banner.appendChild(node("span", "", t("Signed in as {user} by admin {admin}", { user: state.address, admin })));
  const end = node("button", "mt-btn", t("End session"));
  end.type = "button";
  end.addEventListener("click", () => signOut(true));
  banner.appendChild(end);
  document.querySelector(".web-topbar").after(banner);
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
  shared.otherLoad++; // drops "Other results" still loading
  el("web-other").hidden = true;
  el("web-other").textContent = "";
  shared.knownSenders = null;
  shared.lastUnread = null;
  clearReading();
  loadFolders()
    .then(() => openFolder("INBOX"))
    .catch((error) => toast(error.message, "error"));
}

export async function signOut(revoke) {
  // Unsaved edits of an open message go to Drafts while the session works.
  const pane = el("web-compose");
  if (revoke && state.token && pane) {
    if (pane.saveNow) await pane.saveNow();
    if (pane.cleanup) pane.cleanup();
  }
  // Signing out also ends this browser's new-mail pushes (the next user here starts without).
  if (revoke && state.token && "serviceWorker" in navigator) {
    const push = await navigator.serviceWorker.getRegistration("/web/").then((r) => r && r.pushManager && r.pushManager.getSubscription()).catch(() => null);
    if (push) {
      await api("/mail/push/delete", { method: "POST", body: { endpoint: push.endpoint } }).catch(() => {});
      await push.unsubscribe().catch(() => {});
    }
  }
  let unconfirmed = false;
  if (revoke && state.token) {
    await api("/session", { method: "DELETE" }).catch(() => {
      // A 401 already dropped the token (that session is gone); anything else left it valid on the server.
      unconfirmed = Boolean(state.token);
    });
  }
  state.token = null;
  state.shared = null;
  state.impersonatedBy = null;
  saveImpersonation(null);
  document.getElementById("web-impersonation")?.remove();
  el("web-delegated").hidden = true;
  document.getElementById("web-mailbox")?.remove();
  if (streamAbort) streamAbort.abort();
  shared.recentRecipients = null;
  shared.knownSenders = null;
  shared.contactsCache = [];
  storage("clear");
  if (unconfirmed) {
    try {
      window.sessionStorage.setItem(UNCONFIRMED_KEY, "1");
    } catch (_) {
      // Blocked storage: the warning is lost with the reload.
    }
  }
  // Signing out: a fresh page, so no view (calendar, people, tasks), draft
  // or settings pane of this user stays in the tab. An expired session
  // keeps the page: the same user signs back in to an open draft.
  if (revoke) return window.location.reload();
  document.body.classList.remove("web--in");
  el("web-me-name").textContent = t("Not signed in");
  el("web-nav").textContent = "";
  el("web-messages").textContent = "";
  shared.otherLoad++; // drops "Other results" still loading
  el("web-other").hidden = true;
  el("web-other").textContent = "";
  clearReading();
  // Open dialogs (message source, previews) and settings must not outlive the session.
  el("web-dialog-host").textContent = "";
  el("web-settings")?.remove();
  showSignIn();
}

// Side effects, run once by web.js after every module has loaded.
export function boot() {
  hooks.signOut = signOut;
}
