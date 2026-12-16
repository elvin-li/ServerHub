import { computed, inject, ref } from 'vue'
import { asArray, asRecord, finiteText } from '../lib/finite'

const MESSAGES = {}
const LOADED_DOMAINS = {}
const DOMAIN_LOADS = new Map()
const ACTIVE_DOMAINS = new Set(['core'])
const messagesVersion = ref(0)

const DOMAIN_LOADERS = {
  // Every locale is split into a small `core` chunk (shell, nav, auth, errors,
  // dashboard, services) and five domain chunks loaded on demand per route.
  en: {
    core: () => import('./locales/en/core.js'),
    storage: () => import('./locales/en/storage.js'),
    workloads: () => import('./locales/en/workloads.js'),
    network: () => import('./locales/en/network.js'),
    ops: () => import('./locales/en/ops.js'),
    settings: () => import('./locales/en/settings.js'),
  },
  'zh-CN': {
    core: () => import('./locales/zh-CN/core.js'),
    storage: () => import('./locales/zh-CN/storage.js'),
    workloads: () => import('./locales/zh-CN/workloads.js'),
    network: () => import('./locales/zh-CN/network.js'),
    ops: () => import('./locales/zh-CN/ops.js'),
    settings: () => import('./locales/zh-CN/settings.js'),
  },
  ja: {
    core: () => import('./locales/ja/core.js'),
    storage: () => import('./locales/ja/storage.js'),
    workloads: () => import('./locales/ja/workloads.js'),
    network: () => import('./locales/ja/network.js'),
    ops: () => import('./locales/ja/ops.js'),
    settings: () => import('./locales/ja/settings.js'),
  },
}

const ROUTE_DOMAIN = {
  main: 'storage',
  pool: 'storage',
  files: 'storage',
  shares: 'storage',
  photoshub: 'storage',
  backups: 'storage',
  containers: 'workloads',
  compose: 'workloads',
  apps: 'workloads',
  vms: 'workloads',
  brew: 'workloads',
  ollama: 'workloads',
  network: 'network',
  gateway: 'network',
  sites: 'network',
  wireguard: 'network',
  health: 'ops',
  scheduler: 'ops',
  tools: 'ops',
  terminal: 'ops',
  audit: 'ops',
  bookmarks: 'ops',
  modules: 'ops',
  settings: 'settings',
  users: 'settings',
  account: 'settings',
}

export const LOCALES = [
  { id: 'zh-CN', labelKey: 'lang.zhCN', native: '简体中文' },
  { id: 'en', labelKey: 'lang.en', native: 'English' },
  { id: 'ja', labelKey: 'lang.ja', native: '日本語' },
]

const STORAGE_KEY = 'serverhub.locale'

//: Default fallback when the browser asks for an unsupported locale.
export const FALLBACK_LOCALE = 'en'

function isSupportedLocale(id) {
  return Boolean(MESSAGES[id] || DOMAIN_LOADERS[id])
}

function matchLocale(tag) {
  const low = String(tag || '').toLowerCase()
  if (!low) return null
  if (low.startsWith('zh')) return 'zh-CN'
  if (low.startsWith('ja')) return 'ja'
  if (low.startsWith('en')) return 'en'
  return null
}

function detectLocale() {
  try {
    const saved = localStorage.getItem(STORAGE_KEY)
    if (saved && isSupportedLocale(saved)) return saved
  } catch {}
  // Respect the whole preference list: a browser set to [de, en] should get
  // English rather than falling through on the first entry alone.
  const tags = typeof navigator === 'undefined'
    ? []
    : [...asArray(navigator.languages), navigator.language || '']
  for (const tag of tags) {
    const hit = matchLocale(tag)
    if (hit) return hit
  }
  return FALLBACK_LOCALE
}

async function loadDomain(id, domain) {
  const loaded = (LOADED_DOMAINS[id] ||= new Set())
  if (loaded.has(domain)) return MESSAGES[id]
  const loader = DOMAIN_LOADERS[id]?.[domain]
  if (!loader) return null

  const cacheKey = `${id}:${domain}`
  let pending = DOMAIN_LOADS.get(cacheKey)
  if (!pending) {
    pending = loader()
      .then((module) => {
        const chunk = module.default
        if (!chunk || typeof chunk !== 'object' || Array.isArray(chunk)) {
          throw new TypeError(`Locale ${id}/${domain} has no default message dictionary`)
        }
        const target = (MESSAGES[id] ||= {})
        Object.assign(target, asRecord(chunk))
        loaded.add(domain)
        messagesVersion.value += 1
        return target
      })
      .finally(() => DOMAIN_LOADS.delete(cacheKey))
    DOMAIN_LOADS.set(cacheKey, pending)
  }
  return pending
}

async function loadDomainsForLocale(id, domains) {
  const results = await Promise.all(domains.map((d) => loadDomain(id, d)))
  return results.every(Boolean) ? MESSAGES[id] : null
}

function getByPath(obj, path) {
  if (!obj || !path) return undefined
  const parts = path.split('.')
  let cur = obj
  for (const p of parts) {
    if (cur == null || typeof cur !== 'object' || Array.isArray(cur)) return undefined
    cur = asRecord(cur)[p]
  }
  return cur
}

function format(str, params) {
  if (!params || typeof str !== 'string') return str
  const rec = asRecord(params)
  return str.replace(/\{(\w+)\}/g, (_, k) => {
    if (rec[k] == null) return `{${k}}`
    return String(finiteText(rec[k], ''))
  })
}

const locale = ref(detectLocale())
let localeRequest = 0

export function t(key, params) {
  void messagesVersion.value
  const loc = locale.value
  let val = getByPath(MESSAGES[loc], key)
  // English is the sole fallback so missing keys never render mixed languages.
  if (val == null && loc !== 'en') val = getByPath(MESSAGES.en, key)
  if (val == null) return key
  return format(val, params)
}

// Health checks ship stable machine codes (same registry as api_error in
// hub/errors.py) instead of prose, so the panel can translate them.
const ERR_CODE = /^[a-z0-9]+(?:\.[a-z0-9_]+)+$/

/** Translate an errors.py code ('area.code'); anything else passes through. */
function errText(v) {
  if (typeof v !== 'string' || !ERR_CODE.test(v)) return v
  const key = `err.${v}`
  const s = t(key)
  return s === key ? v : s
}

function applyDocumentLocale(id) {
  if (typeof document !== 'undefined') {
    document.documentElement.setAttribute('lang', id === 'zh-CN' ? 'zh-CN' : id)
  }
}

export async function ensureRouteLocale(routeName, id = locale.value) {
  const domain = ROUTE_DOMAIN[routeName]
  if (!domain) return true
  ACTIVE_DOMAINS.add(domain)
  try {
    if (await loadDomain(id, domain)) return true
  } catch {
    if (id !== FALLBACK_LOCALE) {
      try {
        return Boolean(await loadDomain(FALLBACK_LOCALE, domain))
      } catch {
        return false
      }
    }
  }
  return false
}

export async function setLocale(id, { coreOnly = false } = {}) {
  if (!isSupportedLocale(id)) return false
  const request = ++localeRequest
  const domains = !coreOnly && import.meta.env?.MODE === 'test'
    ? Object.keys(DOMAIN_LOADERS[id] || {})
    : [...ACTIVE_DOMAINS]
  try {
    if (!await loadDomainsForLocale(id, domains)) return false
  } catch {
    return false
  }
  // If two dictionaries race, only the user's latest choice may win.
  if (request !== localeRequest) return false

  locale.value = id
  try {
    localStorage.setItem(STORAGE_KEY, id)
  } catch {}
  applyDocumentLocale(id)
  return true
}

export async function initializeI18n() {
  // Load only the core dictionary on first paint so secondary route prose
  // stays out of the boot critical path; route-specific namespaces load in
  // parallel during router.beforeEach / warmLandingChunk().
  const requested = locale.value
  if (await setLocale(requested, { coreOnly: true })) return true
  if (requested !== FALLBACK_LOCALE) return setLocale(FALLBACK_LOCALE, { coreOnly: true })
  return false
}

function useI18n() {
  // reactive locale + loaded-domain version for computed labels
  const loc = locale
  return {
    locale: loc,
    locales: LOCALES,
    t: (key, params) => {
      void loc.value
      void messagesVersion.value
      return t(key, params)
    },
    errText: (v) => {
      void loc.value
      void messagesVersion.value
      return errText(v)
    },
    setLocale,
    /** computed helper: tRef('nav.dashboard') */
    tt: (key) => computed(() => {
      void loc.value
      void messagesVersion.value
      return t(key)
    }),
  }
}

const I18N_KEY = Symbol('i18n')

export function provideI18n(app) {
  // initializeI18n() loads the selected core dictionary before the app mounts.
  applyDocumentLocale(locale.value)
  const api = {
    locale,
    locales: LOCALES,
    t: (key, params) => {
      void locale.value
      void messagesVersion.value
      return t(key, params)
    },
    errText: (v) => {
      void locale.value
      void messagesVersion.value
      return errText(v)
    },
    setLocale,
  }
  app.provide(I18N_KEY, api)
  app.config.globalProperties.$t = (key, params) => {
    void locale.value
    void messagesVersion.value
    return t(key, params)
  }
  return api
}

export function injectI18n() {
  return inject(I18N_KEY, null) || useI18n()
}
