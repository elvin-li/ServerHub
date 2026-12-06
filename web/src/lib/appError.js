/**
 * Last-resort surfacing for failures nothing else caught.
 *
 * Funnel uncaught render-time exceptions and unhandled promise rejections
 * through a window event that App.vue renders as a localized toast while
 * preserving console.error diagnostics.
 */
import { isChunkLoadError } from './chunkRecovery'

export const APP_ERROR_EVENT = 'serverhub:app-error'

export function reportAppError(error, context) {
  console.error('[ServerHub]', context, error)
  try {
    window.dispatchEvent(new CustomEvent(APP_ERROR_EVENT, { detail: { error, context } }))
  } catch {
    // The console line above already recorded it.
  }
}

/**
 * Install the Vue error handler and the window unhandledrejection listener.
 * Returns a disposer (used by tests; the real app keeps them for the page's
 * lifetime).
 */
export function installGlobalErrorHandlers(app) {
  app.config.errorHandler = (error, _instance, info) => reportAppError(error, info)

  const onRejection = (event) => {
    // A stale-chunk rejection is already being answered with a one-shot reload
    // (lib/chunkRecovery.js); a toast on top of that reload is only noise.
    if (isChunkLoadError(event.reason)) return
    // Suppress the browser's own duplicate console entry — reportAppError logs.
    event.preventDefault()
    reportAppError(event.reason, 'unhandledrejection')
  }
  window.addEventListener('unhandledrejection', onRejection)
  return () => window.removeEventListener('unhandledrejection', onRejection)
}
