(() => {
  "use strict";

  // Rmail web client shell. There is no webmail backend yet, so the page shows
  // the application frame with a "not available yet" state and no mail data.

  const el = (id) => document.getElementById(id);

  function icon(name) {
    const span = document.createElement("span");
    span.className = `ms-Icon ms-Icon--${name}`;
    span.setAttribute("aria-hidden", "true");
    return span;
  }

  function toast(message) {
    const item = document.createElement("div");
    item.className = "mt-toast mt-toast--warning";
    item.appendChild(icon("Warning"));
    const text = document.createElement("span");
    text.textContent = message;
    item.appendChild(text);
    el("web-toast-host").appendChild(item);
    window.setTimeout(() => item.remove(), 4200);
  }

  function closeLauncher() {
    el("web-launcher").hidden = true;
  }

  document.addEventListener("click", (event) => {
    const target = event.target.closest("[data-action]");
    if (!target) {
      if (!el("web-launcher").hidden && !el("web-launcher").contains(event.target)) closeLauncher();
      return;
    }
    const action = target.dataset.action;
    if (action === "app-launcher") {
      el("web-launcher").hidden = !el("web-launcher").hidden;
      return;
    }
    event.preventDefault();
    closeLauncher();
    if (action === "unavailable") toast(`${target.dataset.feature || "This app"} is not available yet.`);
    else if (action === "help") toast("Webmail is not available yet. Use an IMAP or POP3 mail client.");
    else toast("Webmail is not available yet.");
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeLauncher();
  });
})();
