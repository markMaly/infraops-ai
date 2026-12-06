/* JARVIS offline application shell only. Never cache credentials or API data. */
const SHELL_PREFIX = 'jarvis-shell-';
const SHELL = 'jarvis-shell-v2';
const ALLOW = new Set(['/', '/manifest.webmanifest', '/ui-icon.svg']);
const ALLOW_EXACT = new Set(['/', '/manifest.webmanifest', '/ui-icon.svg', '/sw.js']);

function isOwnedShellCache(name) {
  return typeof name === 'string' && name.startsWith(SHELL_PREFIX);
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(SHELL)
      .then((cache) => cache.addAll(['/', '/manifest.webmanifest', '/ui-icon.svg']))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  // BUG-221: only delete owned jarvis-shell-* caches, never unrelated same-origin caches.
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => isOwnedShellCache(k) && k !== SHELL).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // Never cache API, authenticated, or query-sensitive responses.
  if (url.search || url.hash) return;
  if (url.pathname.startsWith('/api') || url.pathname.includes('/.')) return;
  if (!ALLOW_EXACT.has(url.pathname)) return;
  event.respondWith((async () => {
    try {
      const fresh = await fetch(req, { cache: 'no-store', redirect: 'manual' });
      // BUG-222: cache only exact static shell URLs with validated opaque-safe responses.
      const type = (fresh.headers.get('content-type') || '').toLowerCase();
      const cacheable =
        fresh.ok &&
        fresh.type === 'basic' &&
        fresh.status === 200 &&
        !fresh.redirected &&
        ALLOW.has(url.pathname) &&
        (
          (url.pathname === '/' && type.includes('text/html')) ||
          (url.pathname === '/manifest.webmanifest' && (type.includes('manifest') || type.includes('json'))) ||
          (url.pathname === '/ui-icon.svg' && type.includes('svg'))
        );
      if (cacheable) {
        const cache = await caches.open(SHELL);
        cache.put(req, fresh.clone());
      }
      return fresh;
    } catch (err) {
      const cached = await caches.match(req);
      if (cached) return cached;
      return new Response('JARVIS is offline. Live infrastructure status is unavailable.', {
        status: 503,
        headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      });
    }
  })());
});
