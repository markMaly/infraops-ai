/* JARVIS offline application shell only. Never cache credentials or API data. */
const SHELL = 'jarvis-shell-v1';
const ALLOW = new Set(['/', '/manifest.webmanifest', '/ui-icon.svg', '/sw.js']);
self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(SHELL).then((cache) => cache.addAll(['/', '/manifest.webmanifest', '/ui-icon.svg'])).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (event) => {
  event.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== SHELL).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api') || url.pathname.includes('.')) {
    /* never treat authenticated JSON as cacheable shell */
  }
  if (!ALLOW.has(url.pathname) && url.pathname !== '/') return;
  event.respondWith((async () => {
    try {
      const fresh = await fetch(req, { cache: 'no-store' });
      if (fresh.ok && (url.pathname === '/' || ALLOW.has(url.pathname))) {
        const cache = await caches.open(SHELL);
        cache.put(req, fresh.clone());
      }
      return fresh;
    } catch (err) {
      const cached = await caches.match(req);
      if (cached) return cached;
      return new Response('JARVIS is offline. Live infrastructure status is unavailable.', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
  })());
});
