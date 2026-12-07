/* JARVIS offline application shell only. Never cache credentials or API data. */
const SHELL_PREFIX = 'jarvis-shell-';
const SHELL = 'jarvis-shell-v4';
const PUBLIC_SHELL = [
  '/offline.html',
  '/manifest.webmanifest',
  '/ui-icon.svg',
];
const ALLOW_EXACT = new Set(['/offline.html', '/manifest.webmanifest', '/ui-icon.svg']);

function isOwnedShellCache(name) {
  return typeof name === 'string' && name.startsWith(SHELL_PREFIX);
}

function cacheControlForbidsStore(response) {
  const cc = (response.headers.get('cache-control') || '').toLowerCase();
  return cc.includes('no-store') || cc.includes('private');
}

function isPublicShellResponse(url, response) {
  if (!response || !response.ok || response.type !== 'basic' || response.status !== 200 || response.redirected) {
    return false;
  }
  if (cacheControlForbidsStore(response)) return false;
  // Cloudflare Access / login interstitial markers
  const server = (response.headers.get('server') || '').toLowerCase();
  if (server.includes('cloudflare') && response.headers.get('cf-access-authenticated-user-email')) {
    return false;
  }
  const type = (response.headers.get('content-type') || '').toLowerCase();
  if (url.pathname === '/offline.html') {
    return type.includes('text/html');
  }
  if (url.pathname === '/manifest.webmanifest') {
    return type.includes('manifest') || type.includes('json');
  }
  if (url.pathname === '/ui-icon.svg') {
    return type.includes('svg');
  }
  return false;
}

async function precachePublicShell(cache) {
  for (const path of PUBLIC_SHELL) {
    try {
      const req = new Request(path, { cache: 'no-store', redirect: 'manual', credentials: 'same-origin' });
      const fresh = await fetch(req);
      const url = new URL(req.url, self.location.origin);
      if (isPublicShellResponse(url, fresh)) {
        await cache.put(req, fresh.clone());
      }
    } catch (err) {
      // Fail closed: missing shell asset simply stays uncached.
    }
  }
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(SHELL)
      .then((cache) => precachePublicShell(cache))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  // AUD-009/019: only delete owned jarvis-shell-* caches, never unrelated same-origin caches.
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => isOwnedShellCache(k) && k !== SHELL).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  // Clear owned shell caches on logout / account change.
  if (event && event.data && event.data.type === 'JARVIS_CLEAR_SHELL_CACHE') {
    event.waitUntil(
      caches.keys().then((keys) => Promise.all(keys.filter(isOwnedShellCache).map((k) => caches.delete(k))))
    );
  }
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // Never cache API, authenticated dashboard HTML, or query-sensitive responses.
  if (url.search || url.hash) return;
  if (url.pathname.startsWith('/api') || url.pathname.includes('/.')) return;
  // Root navigation is network-only, with a strictly public offline fallback.
  // Never substitute cached HTML for an HTTP denial or login redirect.
  if (url.pathname === '/' || url.pathname === '/index.html') {
    if (req.mode !== 'navigate') return;
    event.respondWith((async () => {
      try { return await fetch(req, { cache: 'no-store' }); }
      catch (err) {
        const cache = await caches.open(SHELL);
        const offline = await cache.match('/offline.html');
        if (offline && isPublicShellResponse(new URL('/offline.html', self.location.origin), offline)) return offline;
        return new Response('JARVIS offline. Live status unavailable.', {status:503,headers:{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store'}});
      }
    })());
    return;
  }
  if (!ALLOW_EXACT.has(url.pathname)) return;
  event.respondWith((async () => {
    try {
      const fresh = await fetch(req, { cache: 'no-store', redirect: 'manual', credentials: 'same-origin' });
      if (isPublicShellResponse(url, fresh)) {
        const cache = await caches.open(SHELL);
        // RES-009: await put so activate rotation cannot drop a just-fetched shell asset.
        await cache.put(req, fresh.clone());
      }
      return fresh;
    } catch (err) {
      // AUD-019: only look up the currently owned application shell cache.
      const cache = await caches.open(SHELL);
      const cached = await cache.match(req, { ignoreSearch: true });
      if (cached) return cached;
      return new Response('JARVIS is offline. Live infrastructure status is unavailable.', {
        status: 503,
        headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
      });
    }
  })());
});
