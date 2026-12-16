import { t } from '../i18n/index.js'
import { asArray, asRecord, asTrimmed, asUri, jsonDump, jsonLoad, recGet } from '../lib/finite.js'
import {
  adminPasswordHeaders,
  clearAdminPassword,
  getAdminPassword,
  promptAdminPassword,
  setAdminPassword,
} from '../lib/adminPassword.js'
import { errorText, json, jsonBody, markAuthLost } from './core.js'

// Managed applications / autostart / credentials
export const getManagedApps = (force = false) =>
  json(`/api/apps/managed${force ? '?force=true' : ''}`)
export const getManagedAppDetail = (id) =>
  json(`/api/apps/managed/detail?id=${asUri(id)}`)
export const manageApp = (id, action, removeData = false) =>
  json('/api/apps/managed/action', jsonBody('POST', { id, action, remove_data: removeData }))
export const getManagedAppLogs = (id, lines = 150) =>
  json(`/api/apps/managed/logs?id=${asUri(id)}&lines=${lines}`)
export const getAutostartApps = (force = false) =>
  json(`/api/apps/autostart${force ? '?force=true' : ''}`)
export const setAppAutostart = (id, enabled, policy = undefined) =>
  json('/api/apps/autostart', jsonBody('POST', {
    id,
    enabled: Boolean(enabled),
    ...(policy == null ? {} : { policy }),
  }))
export const setDockerAutostartPolicy = (name, policy) =>
  json('/api/apps/autostart/docker-policy', jsonBody('POST', { name, policy }))
export const runAppAutostartNow = () =>
  json('/api/apps/autostart/run-now', { method: 'POST' })
export const getAppCredential = (id) =>
  json(`/api/apps/credentials?id=${asUri(id)}`)
export const saveAppCredential = (body) =>
  json('/api/apps/credentials', jsonBody('POST', body))
export const deleteAppCredential = (id) =>
  json(`/api/apps/credentials?id=${asUri(id)}`, { method: 'DELETE' })

// Homebrew services. Service actions can run for up to 120 seconds server-side.
const BREW_ACTION_TIMEOUT = 130000
export const getBrewServices = () => json('/api/brew/services')
export const brewAction = (name, action) =>
  json(`/api/brew/services/${asUri(name)}/action`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ action }),
  }, BREW_ACTION_TIMEOUT)

export const getCatalog = () => json('/api/catalog')
const CATALOG_INSTALL_TIMEOUT = 900000 // brew cask / pull can exceed 30s

export async function installCatalog(id, variables = {}) {
  const url = `/api/catalog/${asUri(id)}/install`
  const body = jsonDump({ confirm: true, variables })
  for (let attempt = 0; attempt < 3; attempt++) {
    const r = await json(
      url,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...adminPasswordHeaders(),
        },
        body,
      },
      CATALOG_INSTALL_TIMEOUT,
    )
    if (r.error !== 'password_required' && r.error !== 'password_incorrect') return r
    const incorrect = r.error === 'password_incorrect'
    if (incorrect) clearAdminPassword()
    let password = incorrect ? '' : getAdminPassword()
    if (!password) password = await promptAdminPassword(incorrect)
    if (!password) return r
    setAdminPassword(password)
  }
  return json(
    url,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...adminPasswordHeaders(),
      },
      body,
    },
    CATALOG_INSTALL_TIMEOUT,
  )
}
export const uninstallCatalog = (id, { remove_data = true } = {}) =>
  json(
    `/api/catalog/${asUri(id)}/uninstall`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: jsonDump({ confirm: true, remove_data }),
    },
    CATALOG_INSTALL_TIMEOUT,
  )

// Remote template catalog source (admin action; sync may download many files)
const CATALOG_SYNC_TIMEOUT = 120000
export const getCatalogRemote = () => json('/api/catalog/remote')
export const setCatalogRemoteSource = (url) =>
  json('/api/catalog/remote', jsonBody('PUT', { url }))
export const checkCatalogRemoteUpdates = () =>
  json('/api/catalog/remote/check', { method: 'POST' }, CATALOG_SYNC_TIMEOUT)
export const restoreCatalogBuiltin = (id) =>
  json('/api/catalog/remote/restore', jsonBody('POST', { id }))

const PHOTOSHUB_ACTION_TIMEOUT = 600000
export const getPhotosHubConfig = () => json('/api/photoshub/config')
export const patchPhotosHubConfig = (body) => json('/api/photoshub/config', jsonBody('PATCH', body))
export const getPhotosHubPending = () => json('/api/photoshub/pending-delete')
// A URL, not a request: the browser loads previews itself via <img>, so the
// panel session authorises them and the Immich API key stays on the server.
export const photosHubThumbUrl = (id) =>
  `/api/photoshub/pending-delete/thumb/${asUri(id)}`
export const postPhotosHubAction = (action) =>
  json('/api/photoshub/action', jsonBody('POST', { action }), PHOTOSHUB_ACTION_TIMEOUT)
export const postPhotosHubPendingRemove = (ids) =>
  json('/api/photoshub/pending-delete/remove', jsonBody('POST', { ids }))
export const getPhotosHubLogs = (name) => json(`/api/photoshub/logs/${name}`)

// ── Ollama local LLM (hub/routers/ollama_api.py) ─────────────────────────────
const OLLAMA_TEST_TIMEOUT = 130000
export const getOllamaStatus = (force = false) =>
  json(`/api/ollama/status${force ? '?force=true' : ''}`)
export const controlOllamaService = (action) =>
  json('/api/ollama/service', jsonBody('POST', { action }), 45000)
export const switchOllamaModel = (model, start = true) =>
  json('/api/ollama/models/switch', jsonBody('POST', { model, start }), 45000)
export const startOllamaPull = (model, mirror = '') =>
  json('/api/ollama/pull', jsonBody('POST', { model, ...(mirror ? { mirror } : {}) }))
export const getOllamaPullLog = () => json('/api/ollama/pull/log')
export const deleteOllamaModel = (model) =>
  json('/api/ollama/models/delete', jsonBody('POST', { model, confirm: true }))
export const unloadOllamaModel = (model) =>
  json('/api/ollama/models/unload', jsonBody('POST', { model }))
export const testOllamaModel = (model, prompt, numPredict = 128) =>
  json('/api/ollama/test', jsonBody('POST', { model, prompt, num_predict: numPredict }), OLLAMA_TEST_TIMEOUT)

export async function chatOllamaModel(model, messages, numPredict = 128, { onChunk, signal } = {}) {
  const ctrl = new AbortController()
  const onAbort = () => ctrl.abort()
  if (signal) {
    if (signal.aborted) ctrl.abort()
    else signal.addEventListener('abort', onAbort, { once: true })
  }
  const timer = setTimeout(() => ctrl.abort(), OLLAMA_TEST_TIMEOUT)
  try {
    const r = await fetch('/api/ollama/chat', {
      ...jsonBody('POST', { model, messages, num_predict: numPredict }),
      signal: ctrl.signal,
    })
    if (!r.ok) {
      const j = await r.json().catch(() => ({}))
      const err = new Error(errorText(j, r.statusText))
      err.status = r.status
      err.body = j
      err.code = (j?.detail && typeof j.detail === 'object' && j.detail.code) || null
      if (r.status === 401) {
        markAuthLost('/api/ollama/chat')
      }
      throw err
    }
    const reader = r.body?.getReader?.()
    if (!reader) {
      throw new Error(t('err.request_failed'))
    }
    const decoder = new TextDecoder()
    let buf = ''
    let content = ''
    let thinking = ''
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      buf += decoder.decode(value, { stream: true })
      const lines = buf.split('\n')
      buf = lines.pop() ?? ''
      for (const line of lines) {
        const trimmed = asTrimmed(line)
        if (!trimmed) continue
        const parsed = jsonLoad(trimmed)
        if (parsed == null || typeof parsed !== 'object') continue
        const chunk = asRecord(parsed)
        if (recGet(chunk, 'error')) {
          const code = asTrimmed(recGet(chunk, 'code'))
          const key = code ? `err.${code}` : ''
          const translated = key ? t(key) : ''
          const err = new Error(translated && translated !== key ? translated : String(recGet(chunk, 'error')))
          err.status = 502
          if (code) err.code = code
          throw err
        }
        const msg = asRecord(recGet(chunk, 'message'))
        if (recGet(msg, 'content')) content += recGet(msg, 'content')
        if (recGet(msg, 'thinking')) thinking += recGet(msg, 'thinking')
        const snap = { ok: true, model, content, thinking, done: Boolean(recGet(chunk, 'done')) }
        if (signal?.aborted) {
          const err = new Error('aborted')
          err.name = 'AbortError'
          throw err
        }
        onChunk?.(snap)
        if (recGet(chunk, 'done')) return snap
      }
    }
    if (signal?.aborted) {
      const err = new Error('aborted')
      err.name = 'AbortError'
      throw err
    }
    const snap = { ok: true, model, content, thinking, done: true }
    onChunk?.(snap)
    return snap
  } catch (e) {
    if (e.name === 'AbortError') {
      const userAborted = Boolean(signal?.aborted)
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
    if (signal) signal.removeEventListener('abort', onAbort)
  }
}

// ── In-panel assistant (hub/routers/assistant_api.py) ────────────────────────
export const askAssistant = (query, { locale = 'zh-CN', action = 'auto', history = [], path = '', signal } = {}) =>
  json('/api/assistant/ask', { ...jsonBody('POST', {
    query,
    locale,
    action,
    history: asArray(history).map((turn) => asRecord(turn)),
    path,
  }), signal }, OLLAMA_TEST_TIMEOUT)
