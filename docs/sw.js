"use strict";
/* Vitrine offline: guarda só a casca da página (HTML/CSS/JS/ícones).
   O catálogo em si fica no localStorage da página, já conferido. */
const CACHE = "db-vitrine-v1";
const SHELL = [
  "./", "index.html", "style.css", "app.js",
  "manifest.webmanifest", "icon.svg", "icon-192.png", "icon-512.png",
];
self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting())
  );
});
self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});
self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  // Catálogo: sempre rede primeiro (a página cai pro cache dela se falhar).
  if (url.hostname.endsWith("firebaseio.com")) return;
  if (event.request.method !== "GET" || url.origin !== self.location.origin) return;
  event.respondWith(
    caches.match(event.request).then((cached) =>
      cached || fetch(event.request).then((response) => {
        const copy = response.clone();
        caches.open(CACHE).then((cache) => cache.put(event.request, copy));
        return response;
      })
    )
  );
});
