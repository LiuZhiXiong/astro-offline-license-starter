/**
 * Astro Offline License Starter — Offline-First Service Worker
 *
 * Key architectural rules (Astro `build.format: 'file'`):
 * 1. Registered ONLY inside `/app` (`src/pages/app.astro`) — NEVER on SEO/marketing `/`.
 * 2. `NAVIGATE_FALLBACK` is `'/app'` (NEVER `'/app.html'`), matching clean URLs on Cloudflare Pages.
 * 3. `.wasm` binaries are intentionally EXCLUDED from precache so first-load stays fast;
 *    same-origin `.wasm` requests use a dedicated CacheFirst runtime cache instead.
 */

const CACHE_VERSION = 'aol-v1';
const APP_SHELL_CACHE = `${CACHE_VERSION}-shell`;
const ASSET_CACHE = `${CACHE_VERSION}-assets`;
const WASM_CACHE = `${CACHE_VERSION}-wasm`;

const NAVIGATE_FALLBACK = '/app';

// Precache ONLY the lightweight app shell (explicitly excluding any `.wasm` assets).
const PRECACHE_URLS = [
  NAVIGATE_FALLBACK,
  '/manifest.webmanifest',
  '/icons/icon-192.svg',
  '/icons/icon-512.svg',
].filter((url) => !url.endsWith('.wasm'));

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(APP_SHELL_CACHE)
      .then((cache) => cache.addAll(PRECACHE_URLS))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  const validCaches = new Set([APP_SHELL_CACHE, ASSET_CACHE, WASM_CACHE]);
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((key) => key.startsWith('aol-') && !validCaches.has(key))
            .map((key) => caches.delete(key)),
        ),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') {
    return;
  }

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) {
    return;
  }

  // 1. Same-origin `.wasm` files: CacheFirst runtime cache (excluded from precache).
  if (url.pathname.endsWith('.wasm')) {
    event.respondWith(
      caches.open(WASM_CACHE).then(async (cache) => {
        const cached = await cache.match(request);
        if (cached) {
          return cached;
        }
        const networkResponse = await fetch(request);
        if (networkResponse.ok) {
          cache.put(request, networkResponse.clone());
        }
        return networkResponse;
      }),
    );
    return;
  }

  // 2. Navigation requests: Network-first with offline fallback to `'/app'`.
  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response.ok && url.pathname === NAVIGATE_FALLBACK) {
            const copy = response.clone();
            void caches.open(APP_SHELL_CACHE).then((cache) => cache.put(NAVIGATE_FALLBACK, copy));
          }
          return response;
        })
        .catch(async () => {
          const shellCache = await caches.open(APP_SHELL_CACHE);
          const fallback = await shellCache.match(NAVIGATE_FALLBACK);
          if (fallback) {
            return fallback;
          }
          return new Response('Offline — open /app while online once to cache the app shell.', {
            status: 503,
            headers: { 'Content-Type': 'text/plain; charset=utf-8' },
          });
        }),
    );
    return;
  }

  // 3. Same-origin Astro build bundles & static assets: Cache-first with background refresh.
  if (
    url.pathname.startsWith('/_astro/') ||
    url.pathname.startsWith('/icons/') ||
    url.pathname === '/manifest.webmanifest'
  ) {
    event.respondWith(
      caches.open(ASSET_CACHE).then(async (cache) => {
        const cached = await cache.match(request);
        const networkPromise = fetch(request)
          .then((response) => {
            if (response.ok) {
              cache.put(request, response.clone());
            }
            return response;
          })
          .catch(() => cached);

        return cached ?? networkPromise;
      }),
    );
  }
});
