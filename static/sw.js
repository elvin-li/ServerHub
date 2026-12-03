// ServerHub Service Worker — offline-first app shell caching
// Vite replaces the placeholder with a stable fingerprint of the build output.
const CACHE_NAME = 'serverhub-f051fbce40de5de3'
// Vite replaces the placeholder with the first-paint assets (entry + vendor
// chunks and CSS) of the build output.
const PRECACHE_ASSETS = ["/assets/Account-DSEEBYyr.css","/assets/AppleContainers-CuNfn5bL.css","/assets/Apps-Bt_eLZ0e.css","/assets/AppsDetailDrawer-BeCazGCd.css","/assets/AppsInstallModal-iHEXC5d1.css","/assets/AppsRemoteModal-IQIJrRhJ.css","/assets/Backups-Bo_Jt-1B.css","/assets/Bookmarks-Df-OM9QZ.css","/assets/Compose-BaNPn5Pc.css","/assets/Dashboard-C4k_HPSe.css","/assets/Files-aRDKcnAd.css","/assets/GroupRules-DfvvMBNF.css","/assets/LineChart-Dtg9WHgy.css","/assets/LoadFailure-s5h3k7m_.css","/assets/Login-CvbbqnCd.css","/assets/Logs-DJZaY4U-.css","/assets/MacSwitch-C40cgBYQ.css","/assets/MainArray-tn0RQdqM.css","/assets/Network-CFnEDqlJ.css","/assets/NotifyChannels-JRlx-oA1.css","/assets/Ollama-BgrxCYt6.css","/assets/PhotosHub-CUfNK8xb.css","/assets/Pool-BPhfEgPC.css","/assets/ScheduleJobForm-wcd8zxG0.css","/assets/ServiceSignatures-D1lSftWQ.css","/assets/Services-NQpM2PWE.css","/assets/Settings-CsYkEP-N.css","/assets/SettingsApiKeys-ChTsaxWH.css","/assets/SettingsLauncher-BO2oFxVi.css","/assets/SettingsTabAccess-CRYBnqjC.css","/assets/SettingsTabAdvanced-MshoWYIY.css","/assets/SettingsTabDatetime-CG_GoBao.css","/assets/SettingsTabDiagnostics-D-iFEf_s.css","/assets/SettingsTabDisk-vL1mi1Im.css","/assets/SettingsTabDocker-CkExDvGa.css","/assets/SettingsTabIdentity-CJ54n1Jf.css","/assets/SettingsTabNetwork-CC7cCIPr.css","/assets/SettingsTabPower-CZuiG204.css","/assets/SettingsTabScheduler-D-P9XBCZ.css","/assets/SettingsTabShares-CpNAL5mC.css","/assets/SettingsTabVms-Blcrwbfk.css","/assets/SettingsTwofa-C4JoY-p3.css","/assets/SettingsUps-vIGf5ALs.css","/assets/Shares-C4VCrsra.css","/assets/Sites-CeAH_G_c.css","/assets/SkeletonLoader-CBLdJ8iz.css","/assets/Terminal-Yhp1M5Q4.css","/assets/Tools-hQ6A_6zL.css","/assets/Users-CVWvozW3.css","/assets/VMs-3ZixOt0O.css","/assets/WireGuard-cH8UwI_v.css","/assets/en-BIqQc-fI.js","/assets/index-CUxJSHs5.css","/assets/index-DG433xVK.js","/assets/vendor-B52AQB8k.js","/assets/xterm-LZoznX6r.css"]
const SHELL_ASSETS = [
  '/',
  '/index.html',
  '/logo.svg',
  '/favicon.svg',
  '/site.webmanifest',
]
// A hung backend must not hang a navigation; fall back to the cached shell.
const NAV_TIMEOUT_MS = 2500

// Only successful responses belong in the cache. A rebuild replaces hashed
// `/assets/*` files; a tab that fetches during that window used to store the
// 404, and cache-first then served that 404 forever — the SPA cannot load a
// locale dictionary and refuses to mount.
function cacheIfOk(request, response) {
  if (!response || !response.ok) return
  const clone = response.clone()
  caches.open(CACHE_NAME).then((cache) => cache.put(request, clone))
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS.concat(PRECACHE_ASSETS)))
  )
  self.skipWaiting()
})

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys()
    const oldCaches = keys.filter(
      (key) => key.startsWith('serverhub-') && key !== CACHE_NAME,
    )
    await Promise.all(oldCaches.map((key) => caches.delete(key)))
    // Claim the open windows but never force-navigate them: a bulk reload of
    // every tab after a deploy turned into a blank-screen storm. Tabs move to
    // the new build through the sw-update-ready banner instead.
    await self.clients.claim()
  })())
})

// Allow main app to trigger cache update (e.g. after deploy)
self.addEventListener('message', (event) => {
  if (event.data === 'skipWaiting') self.skipWaiting()
})

self.addEventListener('fetch', (event) => {
  const { request } = event
  const url = new URL(request.url)

  // Never intercept or cache API calls, non-GETs, or cross-origin requests.
  if (url.pathname === '/api' || url.pathname.startsWith('/api/')) return
  if (request.method !== 'GET' || url.origin !== self.location.origin) return

  // Network-first for navigation (HTML), cache-first for assets
  if (request.mode === 'navigate') {
    event.respondWith((async () => {
      // Race the network against a timeout so a stalled backend falls back to
      // the cached shell instead of leaving the browser spinner spinning.
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), NAV_TIMEOUT_MS)
      try {
        const response = await fetch(request, { signal: controller.signal })
        if (response && response.ok) {
          cacheIfOk(request, response)
          return response
        }
        // A gateway that is up while the panel behind it is restarting answers
        // 502 — a successful fetch of somebody else's error page, so the catch
        // below never sees it. Returning it showed the operator raw nginx
        // output during the restarts the panel performs on itself. The cached
        // shell boots instead and the SPA shows its own reconnect state.
        const stale = (await caches.match(request)) || (await caches.match('/'))
        return (stale && stale.ok) ? stale : response
      } catch {
        const cached = await caches.match(request)
        if (cached && cached.ok) return cached
        const shell = await caches.match('/')
        return (shell && shell.ok) ? shell : undefined
      } finally {
        clearTimeout(timer)
      }
    })())
  } else if (url.pathname.startsWith('/assets/')) {
    // Immutable hashed assets — cache-first, but never reuse a stored miss.
    event.respondWith(
      caches.match(request).then((cached) => {
        if (cached && cached.ok) return cached
        return fetch(request).then((response) => {
          cacheIfOk(request, response)
          return response
        })
      })
    )
  } else {
    // Stale-while-revalidate for other static files (icons, etc.)
    event.respondWith(
      caches.match(request).then((cached) => {
        const fetchPromise = fetch(request).then((response) => {
          cacheIfOk(request, response)
          return response
        }).catch(() => cached && cached.ok ? cached : undefined)
        return (cached && cached.ok ? cached : null) || fetchPromise
      })
    )
  }
})
