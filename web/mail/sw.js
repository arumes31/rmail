// Rmail web app service worker (scope /web/). It keeps only the static app
// shell (the page, styles, scripts, fonts) under this deploy's asset version,
// so the app opens like an installed one. API requests, mail, attachments and
// the session token are never intercepted or stored: without the network the
// page opens but shows no mail. The server fills in VERSION and SHELL.
"use strict";

const CACHE = "rmail-shell-__VERSION__";
const SHELL = __SHELL__;
const PAGE = "/web/";

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting()));
});

// A deploy brings a new version: the previous shells go (only our own caches).
self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((names) => Promise.all(names.filter((name) => name.startsWith("rmail-shell-") && name !== CACHE).map((name) => caches.delete(name))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (request.mode === "navigate" && (url.pathname === "/web/" || url.pathname === "/web")) {
    // Network first, so a new deploy's page (with new asset versions) loads at once.
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response.ok) {
            const copy = response.clone();
            caches.open(CACHE).then((cache) => cache.put(PAGE, copy));
          }
          return response;
        })
        .catch(() => caches.match(PAGE).then((cached) => cached || Response.error()))
    );
    return;
  }
  // Exact versioned asset URLs only; anything else goes to the network untouched.
  if (url.pathname.startsWith("/assets/") && SHELL.includes(url.pathname + url.search)) {
    event.respondWith(caches.match(request).then((cached) => cached || fetch(request)));
  }
});
