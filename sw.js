/* The blog moved to https://heeeyaaa.pages.dev. This replaces the old offline cache:
   it deletes every cached page, unregisters itself and reloads open tabs so the redirect runs. */
self.addEventListener('install', function () { self.skipWaiting(); });
self.addEventListener('activate', function (event) {
  event.waitUntil((async function () {
    var keys = await caches.keys();
    await Promise.all(keys.map(function (k) { return caches.delete(k); }));
    await self.registration.unregister();
    var tabs = await self.clients.matchAll({ type: 'window' });
    tabs.forEach(function (c) { c.navigate(c.url); });
  })());
});
