(() => {
  "use strict";

  // End-user quarantine. The session token lives only in page memory.
  const el = (id) => document.getElementById(id);
  let token = null;

  function toast(message, kind) {
    const item = document.createElement("div");
    item.className = kind === "error" ? "mt-toast mt-toast--error" : "mt-toast";
    item.textContent = message;
    el("q-toast").appendChild(item);
    window.setTimeout(() => item.remove(), 4200);
  }

  async function api(path, method, body) {
    const response = await fetch(`/api/v1/user${path}`, {
      method: method || "GET",
      headers: Object.assign(
        { "Content-Type": "application/json" },
        token ? { Authorization: `Bearer ${token}` } : {}
      ),
      body: body ? JSON.stringify(body) : undefined,
    });
    if (response.status === 401 && token) {
      token = null;
      show(false);
      throw new Error("Your session has ended. Sign in again.");
    }
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(data.error || `Request failed (${response.status})`);
    }
    return response.status === 204 ? null : response.json();
  }

  function show(signedIn) {
    el("q-login").hidden = signedIn;
    el("q-list").hidden = !signedIn;
    if (!signedIn) {
      // Nothing of the last user stays in the page.
      el("q-rows").textContent = "";
      el("q-who").textContent = "";
      el("q-address").value = "";
      el("q-password").value = "";
    }
  }

  function cell(text) {
    const td = document.createElement("td");
    td.textContent = text;
    return td;
  }

  async function load() {
    const data = await api("/quarantine");
    el("q-who").textContent = data.address;
    const rows = el("q-rows");
    rows.textContent = "";
    el("q-empty").hidden = data.messages.length > 0;
    for (const message of data.messages) {
      const tr = document.createElement("tr");
      tr.append(
        cell(new Date(message.held_at * 1000).toLocaleString()),
        cell(message.sender),
        cell(message.subject || "(no subject)"),
        cell(message.score == null ? "-" : message.score.toFixed(1))
      );
      const actions = document.createElement("td");
      for (const [label, method, path, done] of [
        ["Release", "POST", `/quarantine/${encodeURIComponent(message.id)}/release`, "Released to your inbox."],
        ["Delete", "DELETE", `/quarantine/${encodeURIComponent(message.id)}`, "Deleted."],
      ]) {
        // Policy and phishing holds are an administrator's to release: the
        // reason in the row instead of a button.
        if (method === "POST" && !message.releasable) {
          actions.appendChild(document.createTextNode("An administrator must release this message. "));
          continue;
        }
        const button = document.createElement("button");
        button.type = "button";
        button.className = "mt-btn";
        button.textContent = label;
        button.addEventListener("click", async () => {
          if (method === "DELETE" && !window.confirm("Delete this held message permanently?")) return;
          const rowButtons = [...actions.querySelectorAll("button")];
          rowButtons.forEach((b) => { b.disabled = true; });
          try {
            await api(path, method);
            toast(done);
            await load();
          } catch (error) {
            toast(error.message, "error");
          } finally {
            rowButtons.forEach((b) => { b.disabled = false; });
          }
        });
        actions.appendChild(button);
      }
      tr.appendChild(actions);
      rows.appendChild(tr);
    }
  }

  el("q-login").addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = el("q-login").querySelector('button[type="submit"], button');
    if (submit && submit.disabled) return;
    if (submit) submit.disabled = true;
    try {
      const session = await api("/session", "POST", { login: el("q-address").value.trim(), password: el("q-password").value });
      token = session.token;
      el("q-password").value = "";
      show(true);
      await load();
    } catch (error) {
      toast(error.message, "error");
    } finally {
      if (submit) submit.disabled = false;
    }
  });
  el("q-refresh").addEventListener("click", () => load().catch((error) => toast(error.message, "error")));
  el("q-logout").addEventListener("click", async () => {
    await api("/session", "DELETE").catch(() => {});
    token = null;
    show(false);
  });
})();
