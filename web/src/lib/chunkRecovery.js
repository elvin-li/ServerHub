/**
 * Recover when a lazily-loaded route chunk no longer exists on the server.
 *
 * Every page except the dashboard is a dynamic import, and the service worker
 * serves `/assets/` cache-first. A tab holding an older build's `index.html`
 * fails when importing an unvisited route whose chunk hash no longer exists
 * on the server.
 *
 * Treat a failed chunk fetch as a stale shell and reload once to pick up the
 * current `index.html`, guarded by a session flag so genuinely missing server
 * chunks do not cause an infinite reload loop. The flag clears on the next
 * successful navigation so later updates recover too.
 */
const FLAG = 'serverhub-chunk-reload'

/** Errors that mean "the JS module could not be fetched", across browsers. */
const CHUNK_ERROR = /Failed to fetch dynamically imported module|error loading dynamically imported module|Importing a module script failed|Loading chunk \S+ failed|dynamically imported module/i

export function isChunkLoadError(error) {
  if (!error) return false
  const message = String(error.message || error)
  return CHUNK_ERROR.test(message)
}

/**
 * Reload once to pick up a fresh shell. Returns whether a reload was issued.
 */
export function recoverFromStaleChunk({
  storage = globalThis.sessionStorage,
  reload = () => globalThis.location?.reload(),
} = {}) {
  try {
    if (storage?.getItem(FLAG)) return false
    storage?.setItem(FLAG, '1')
  } catch {
    // Private mode can throw on storage access; a single reload is still better
    // than a permanently dead route, but without the flag we must not risk a
    // loop, so decline instead.
    return false
  }
  reload()
  return true
}

/** Clear the guard after a navigation succeeds, so recovery can happen again. */
export function clearStaleChunkFlag({ storage = globalThis.sessionStorage } = {}) {
  try {
    storage?.removeItem(FLAG)
  } catch {
    /* ignore */
  }
}

/**
 * Listen for Vite's preload failure, which fires before the router sees an error.
 */
export function installChunkRecovery({
  target = globalThis,
  storage = globalThis.sessionStorage,
  reload = () => globalThis.location?.reload(),
} = {}) {
  const handler = (event) => {
    // Without preventDefault Vite rethrows, which surfaces an unhandled rejection
    // in the console on top of the reload we are about to do.
    event?.preventDefault?.()
    recoverFromStaleChunk({ storage, reload })
  }
  target?.addEventListener?.('vite:preloadError', handler)
  return handler
}
