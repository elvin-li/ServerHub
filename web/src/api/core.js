import { t } from '../i18n/index.js'
import { asArray, asRecord, asJsonBody, asTrimmed, asUri, finiteText, jsonDump, recGet } from '../lib/finite.js'
import {
  clearAdminPassword,
  encodeAdminPassword,
  getAdminPassword,
  promptAdminPassword,
  setAdminPassword,
} from '../lib/adminPassword.js'
import { inPollTick } from '../lib/pollTick.js'

export const DEFAULT_TIMEOUT = 30000 // 30s — generous for docker ops on LAN
const MAX_RETRIES = 2 // retry failed GET requests up to 2 times
const RETRY_DELAY = 800 // ms between retries

/** Fired when the server reports the session is gone, so the SPA can redirect
 *  instead of leaving every page frozen on stale numbers. */
export const AUTH_LOST_EVENT = 'serverhub:auth-lost'

// A page typically has several polls in flight, so one expired session yields a
// burst of 401s.  Latch here (rather than in a component) so the event fires
// once per session loss and Login.vue can clear it after a successful sign-in.
let authLost = false

/** Called by the login view after authenticating, so a later session loss
 *  redirects again instead of being swallowed by the latch. */
export function resetAuthLost() {
  authLost = false
}

export function markAuthLost(url) {
  if (authLost) return
  authLost = true
  try {
    window.dispatchEvent(new CustomEvent(AUTH_LOST_EVENT, { detail: { url } }))
  } catch {}
}

/** Turn an error payload into localized text.
 *
 *  The backend raises machine-readable codes (see hub/errors.py):
 *      {"detail": {"code": "files.path_protected", "message": "...",
 *                  "params": {...}}}
 *  We translate `err.<code>` and interpolate params, falling back to the
 *  server's English `message` when this build has no key for the code yet.
 *  Legacy string details are passed through unchanged. */
export function errorText(payload, statusText) {
  const body = asRecord(payload)
  const d = recGet(body, 'detail')
  const rec = asRecord(d)
  const code = recGet(rec, 'code')
  if (d && typeof d === 'object' && !Array.isArray(d) && code) {
    const key = `err.${code}`
    const translated = t(key, asRecord(recGet(rec, 'params')))
    const params = asRecord(recGet(rec, 'params'))
    const detail = asTrimmed(recGet(params, 'detail'))
    if (translated !== key) return detail ? `${translated}\n${detail}` : translated
    return detail ? `${finiteText(recGet(rec, 'message'), '') || code}\n${detail}` : finiteText(recGet(rec, 'message'), '') || code
  }
  if (typeof d === 'string' && d) return d
  const items = asArray(d)
  if (items.length) {
    const parts = items.map((it) => {
      const row = asRecord(it)
      const field = asArray(recGet(row, 'loc'))
        .filter((s) => s !== 'body' && s !== 'query').join('.')
      const msg = recGet(row, 'msg') || t('err.request_failed')
      return field ? `${field}: ${msg}` : msg
    })
    return `${t('err.invalid_input')} — ${parts.join('; ')}`
  }
  const bodyMessage = recGet(body, 'message')
  if (typeof bodyMessage === 'string' && bodyMessage) return bodyMessage
  return statusText || t('err.request_failed')
}

export async function json(url, opts, timeout = DEFAULT_TIMEOUT, adminRetry = 0) {
  const isGet = !opts?.method || opts.method === 'GET'
  const attempts = isGet ? MAX_RETRIES + 1 : 1
  const fromPoll = isGet && inPollTick()
  const userSignal = opts?.signal
  const fetchOpts = { ...opts }
  delete fetchOpts.signal

  for (let i = 0; i < attempts; i++) {
    const ctrl = new AbortController()
    const timer = setTimeout(() => ctrl.abort(), timeout)
    const onUserAbort = () => ctrl.abort()
    if (userSignal) {
      if (userSignal.aborted) ctrl.abort()
      else userSignal.addEventListener('abort', onUserAbort, { once: true })
    }
    try {
      const r = await fetch(url, { ...fetchOpts, signal: ctrl.signal })
      const j = await r.json().catch(() => ({}))
      if (!r.ok) {
        const err = new Error(errorText(j, r.statusText))
        err.status = r.status
        err.body = j
        err.code = recGet(recGet(j, 'detail'), 'code') || null
        if (
          (err.code === 'admin.password_required' || err.code === 'admin.password_incorrect') &&
          adminRetry < 3
        ) {
          const incorrect = err.code === 'admin.password_incorrect'
          if (incorrect) clearAdminPassword()
          let password = incorrect ? '' : getAdminPassword()
          if (!password) password = await promptAdminPassword(incorrect)
          if (password) {
            setAdminPassword(password)
            const headers = {
              ...(opts?.headers || {}),
              'X-Admin-Password': encodeAdminPassword(password),
            }
            return json(url, { ...opts, headers }, timeout, adminRetry + 1)
          }
        }
        if (r.status === 401 && !url.includes('/api/auth/')) {
          markAuthLost(url)
        }
        throw err
      }
      return asJsonBody(j)
    } catch (e) {
      const isLast = i === attempts - 1
      const userAborted = Boolean(userSignal?.aborted)
      const pollTimedOut = fromPoll && e.name === 'AbortError'
      if (!isLast && isGet && !userAborted && !pollTimedOut && (e.name === 'AbortError' || e.message === 'Failed to fetch' || e.status === 0)) {
        await new Promise(r => setTimeout(r, RETRY_DELAY * (i + 1)))
        continue
      }
      if (e.name === 'AbortError') {
        const err = new Error(t(userAborted ? 'err.cancelled' : 'err.timeout'))
        err.status = 0
        err.code = userAborted ? 'cancelled' : 'timeout'
        throw err
      }
      if (!e.status && e.message === 'Failed to fetch') {
        const err = new Error(t('err.offline'))
        err.status = 0
        throw err
      }
      throw e
    } finally {
      clearTimeout(timer)
      if (userSignal) userSignal.removeEventListener('abort', onUserAbort)
    }
  }
}

export const jsonBody = (method, body) => ({
  method,
  headers: { 'Content-Type': 'application/json' },
  body: jsonDump(body),
})

export const logoutAuth = () => json('/api/auth/logout', { method: 'POST' })
let statusInFlight = null
let statusFetchFn = null
let statusTimerFn = null
export const getStatus = () => {
  const curFetch = globalThis.fetch
  const curTimer = globalThis.setTimeout
  if (!statusInFlight || statusFetchFn !== curFetch || statusTimerFn !== curTimer) {
    statusFetchFn = curFetch
    statusTimerFn = curTimer
    const req = json('/api/status')
    const clear = () => {
      if (statusInFlight === req) {
        statusInFlight = null
        statusFetchFn = null
        statusTimerFn = null
      }
    }
    req.then(clear, clear)
    statusInFlight = req
  }
  return statusInFlight
}
export const putSettings = (body) =>
  json('/api/settings', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump(body),
  })
export const getPhotosHubStatus = () => json('/api/photoshub/status')
export const getDashboardBootstrap = (range = '24h', points = 400) =>
  json(`/api/dashboard/bootstrap?range=${asUri(range)}&points=${points}`)
export const getAssistantCatalog = (locale = 'zh-CN') =>
  json(`/api/assistant/catalog?locale=${asUri(locale)}`, { priority: 'low' })
