/**
 * Offline Nood- & Huishoudkluis - Service Worker
 * 
 * Strict Cache-First strategie voor 100% offline beschikbaarheid.
 * Pre-cachet de volledige applicatie shell (HTML, CSS, JS modules, iconen).
 */

const CACHE_NAME = 'noodkluis-shell-v2';

const APP_SHELL_ASSETS = [
    './',
    './index.html',
    './manifest.json',
    './css/styles.css',
    './js/app.js',
    './js/attachments.js',
    './js/crypto.js',
    './js/storage.js',
    './js/toolkit.js',
    './icons/icon.svg',
    './icons/icon-192.png',
    './icons/icon-512.png'
];

// Installatie: alle shell bestanden onmiddellijk in cache opslaan
self.addEventListener('install', (event) => {
    event.waitUntil(
        caches.open(CACHE_NAME).then((cache) => {
            console.info('[Service Worker] Pre-cachen van volledige applicatie shell...');
            return cache.addAll(APP_SHELL_ASSETS);
        }).then(() => {
            return self.skipWaiting();
        })
    );
});

// Activatie: oude caches opschonen en controle direct overnemen
self.addEventListener('activate', (event) => {
    event.waitUntil(
        caches.keys().then((keyList) => {
            return Promise.all(
                keyList.map((key) => {
                    if (key !== CACHE_NAME) {
                        console.info('[Service Worker] Oude cache verwijderd:', key);
                        return caches.delete(key);
                    }
                })
            );
        }).then(() => {
            return self.clients.claim();
        })
    );
});

// Fetch: Strikte Cache-First strategie
self.addEventListener('fetch', (event) => {
    // Alleen GET verzoeken verwerken
    if (event.request.method !== 'GET') return;

    event.respondWith(
        caches.match(event.request, { ignoreSearch: true }).then((cachedResponse) => {
            if (cachedResponse) {
                return cachedResponse;
            }

            // Fallback naar netwerk (voor zover online) en cache dynamisch
            return fetch(event.request).then((networkResponse) => {
                if (!networkResponse || networkResponse.status !== 200 || networkResponse.type !== 'basic') {
                    return networkResponse;
                }

                const responseToCache = networkResponse.clone();
                caches.open(CACHE_NAME).then((cache) => {
                    cache.put(event.request, responseToCache);
                });

                return networkResponse;
            }).catch(() => {
                // Als offline en niet in cache, geef de root shell terug
                if (event.request.mode === 'navigate') {
                    return caches.match('./index.html');
                }
            });
        })
    );
});
