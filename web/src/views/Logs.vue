<template>
  <div>
    <div class="page-title">
      <h1>{{ t('logs.title') }}</h1>
      <span class="meta">{{ t('logs.meta') }}</span>
    </div>
    <div class="toolbar">
      <select v-model="sourceId" :aria-label="t('logs.source_label')" @change="load(true)">
        <option v-for="s in asArray(sources)" :key="finiteText(recGet(s, 'id'))" :value="recGet(s, 'id')">
          {{ finiteText(recGet(s, 'name')) }}{{ recGet(s, 'exists') ? ' · ' + fmtSize(recGet(s, 'size')) : t('logs.missing') }}
        </option>
      </select>
      <select v-model.number="lines" :aria-label="t('logs.lines_label')" @change="load(true)">
        <option :value="100">{{ t('logs.lines_n', { n: 100 }) }}</option>
        <option :value="200">{{ t('logs.lines_n', { n: 200 }) }}</option>
        <option :value="500">{{ t('logs.lines_n', { n: 500 }) }}</option>
        <option :value="1000">{{ t('logs.lines_n', { n: 1000 }) }}</option>
        <option :value="2000">{{ t('logs.lines_n', { n: 2000 }) }}</option>
      </select>
      <input v-model="filter" type="text" :placeholder="t('logs.filter_ph')" style="min-width:160px"  :aria-label="t('logs.filter_ph')"/>
      <button class="primary" :disabled="loading" @click="load(true)">{{ t('common.refresh') }}</button>
      <label style="font-size:12px;color:var(--sub);display:flex;align-items:center;gap:6px">
        <input type="checkbox" v-model="auto" /> {{ t('logs.auto') }}
      </label>
      <button class="tiny hide-m" @click="copyLog">{{ t('logs.copy') }}</button>
      <button class="tiny hide-m" @click="downloadLog">{{ t('logs.download') }}</button>
    </div>
    <div v-if="meta" class="detail" style="margin-bottom:8px;white-space:normal">
      <span class="mono">{{ finiteText(recGet(meta, 'path')) }}</span>
      · {{ fmtSize(recGet(meta, 'size')) }}
      · {{ t('logs.lines_n', { n: fmtCount(recGet(meta, 'lines')) }) }}
      <!-- Always-rendered live region, text gated inside: typing in the filter
           otherwise changes nothing a screen reader is told about, so there
           was no way to hear whether the filter matched anything at all. -->
      <span role="status"><template v-if="filter"> · {{ t('logs.matched', { n: finiteN(asArray(displayLines).length) }) }}</template></span>
    </div>
    <LoadFailure v-if="loadError" :detail="loadError" :retry="retry" :busy="loading" />
    <pre v-if="!loaded" class="log-viewer" role="status" aria-live="polite">{{ t('common.loading') }}</pre>
    <!-- tabindex=0: the viewer scrolls (72vh cap) and a scrollable region a
         keyboard cannot reach cannot be scrolled by one (WCAG 2.1.1).  The
         role and name are what a reader announces on landing in it. -->
    <pre
      v-else-if="displayText"
      class="log-viewer"
      tabindex="0"
      role="region"
      :aria-label="t('logs.title')"
    >{{ finiteText(displayText) }}</pre>
    <!-- Filter-miss and empty-file are different answers: "(empty)" on a
         full log whose filter matched nothing told the operator the file
         has no lines. Same split Brew/Health pinned (common.no_match). -->
    <pre v-else-if="!loadError" class="log-viewer" role="status">{{ asTrimmed(finiteText(filter, '')) && finiteText(text, '') ? t('common.no_match') : t('logs.empty') }}</pre>
  </div>
</template>

<script setup>
import { computed, inject, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import { getLogSources, getLogTail } from '../api/client'
import { injectI18n } from '../i18n'
import { copyToClipboard } from '../lib/clipboard'
import { asArray, asRecord, asTrimmed, finiteN, finiteText, jsonLoad, jsonText, recGet } from '../lib/finite'
import { startVisibleInterval } from '../lib/poll'
import LoadFailure from '../components/LoadFailure.vue'

const toast = inject('toast')
const { t } = injectI18n()
const sources = shallowRef([])
const sourceId = ref('')
const lines = ref(200)
const text = ref('')
const meta = shallowRef(null)
const loading = ref(false)
const loaded = ref(false)
const loadError = ref('')
const auto = ref(true)
const filter = ref('')
let timer = null
let loadGeneration = 0
let pageAlive = true
const pendingRevokes = new Set()

function lineText(value) {
  const rendered = finiteText(value, '')
  if (typeof rendered === 'string') return rendered
  if (typeof rendered === 'number') return String(rendered)
  return jsonText(value, '')
}

function asLogLines(raw) {
  if (Array.isArray(raw)) {
    return asArray(raw).map((l) => lineText(l))
  }
  if (raw != null && typeof raw === 'object') {
    const rec = asRecord(raw)
    if (recGet(rec, 'lines') !== undefined && recGet(rec, 'lines') !== raw) return asLogLines(recGet(rec, 'lines'))
    if (recGet(rec, 'log') !== undefined && recGet(rec, 'log') !== raw) return asLogLines(recGet(rec, 'log'))
    const dumped = jsonText(raw, '')
    return dumped ? [dumped] : []
  }
  const text = lineText(raw)
  if (!text) return []
  const parsed = jsonLoad(text)
  if (Array.isArray(parsed)) return asLogLines(parsed)
  if (parsed != null && typeof parsed === 'object') return asLogLines(parsed)
  return text.split('\n')
}

const parsedLines = computed(() => asArray(asLogLines(text.value)))
const displayLines = computed(() => {
  const rawFilter = filter.value
  const f = asTrimmed(rawFilter).toLowerCase()
  const all = parsedLines.value
  return f ? all.filter((l) => lineText(l).toLowerCase().includes(f)) : all
})
const displayText = computed(() => asArray(displayLines.value).map((l) => finiteText(l, '')).join('\n'))

function fmtSize(n) {
  if (n == null || n === 0) return '0 B'
  const u = ['B', 'KB', 'MB', 'GB']
  let i = 0
  let v = finiteN(n, null)
  if (v == null || !Number.isFinite(v) || v < 0) return '—'
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++ }
  return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${u[i]}`
}
function fmtCount(n) {
  const v = finiteN(n, null)
  return v != null && Number.isFinite(v) && v >= 0 ? v : '—'
}

async function loadSources() {
  const generation = loadGeneration
  try {
    const d = asRecord(await getLogSources())
    if (generation !== loadGeneration || !pageAlive) return false
    sources.value = asArray(recGet(d, 'sources')).map((s) => asRecord(s))
    const first = asRecord(asArray(sources.value)[0])
    if (!sourceId.value && asArray(sources.value).length && recGet(first, 'id')) sourceId.value = recGet(first, 'id')
    loadError.value = ''
    return true
  } catch (e) {
    if (generation !== loadGeneration || !pageAlive) return false
    loadError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
    return false
  }
}

// The header fields shown for the open log, kept apart from the log text so
// a tick that read the same path, size and line count can leave `meta` as it
// is: replacing it with an equal copy re-rendered the page every 6 seconds.
const META_KEYS = ['path', 'size', 'lines']
function tailMeta(d) {
  return Object.fromEntries(META_KEYS.map((k) => [k, recGet(d, k)]))
}
function sameMeta(a, b) {
  return a != null && META_KEYS.every((k) => Object.is(recGet(a, k), recGet(b, k)))
}

async function load(manual = false) {
  if (!sourceId.value) {
    loaded.value = true
    return true
  }
  const generation = ++loadGeneration
  const requestedSource = sourceId.value
  const requestedLines = lines.value
  // Only manual or initial loads flip `loading` so background 6s ticks do not
  // flash Refresh or LoadFailure retry buttons.
  if (manual || !loaded.value) loading.value = true
  try {
    const d = asRecord(await getLogTail(requestedSource, requestedLines))
    if (generation !== loadGeneration || !pageAlive || requestedSource !== sourceId.value || requestedLines !== lines.value) return true
    const nextMeta = tailMeta(d)
    if (!sameMeta(meta.value, nextMeta)) meta.value = nextMeta
    // A string ref: Vue already ignores an equal log.
    text.value = recGet(d, 'log')
    loadError.value = ''
    return true
  } catch (e) {
    if (generation !== loadGeneration || !pageAlive) return false
    loadError.value = finiteText(e.message || String(e), '')
    // Same convention as the Audit/Alerts pollers: the 6-second auto-refresh
    // stays silent on failure — LoadFailure already marks the state on screen,
    // and re-toasting every tick while the panel is unreachable interrupts a
    // screen reader over and over. Returning false is lib/poll's backoff
    // sentinel either way.
    if (manual) toast('❌ ' + finiteText(e.message))
    return false
  } finally {
    if (generation === loadGeneration && pageAlive) {
      loading.value = false
      loaded.value = true
    }
  }
}

function retry() {
  if (asArray(sources.value).length) return load(true)
  return loadSources().then((ok) => { if (ok) return load(true) })
}

async function copyLog() {
  // Not keyed on loadGeneration: the 6s tail poll bumps it, and a copy that
  // waited on a clipboard permission prompt lost its toast.
  const ok = await copyToClipboard(displayText.value)
  if (!pageAlive) return
  toast(ok ? t('common.copied') : '❌ ' + t('common.copy_failed'))
}
function downloadLog() {
  const blob = new Blob([displayText.value || ''], { type: 'text/plain' })
  const a = document.createElement('a')
  const url = URL.createObjectURL(blob)
  a.href = url
  a.download = `${sourceId.value || 'log'}.txt`
  // Attached for the click (Files.vue download pattern), and the blob URL
  // outlives it: WebKit cancels a download whose URL is revoked in the same
  // task as the click.
  document.body.appendChild(a)
  a.click()
  a.remove()
  const entry = { timer: 0, url }
  entry.timer = setTimeout(() => {
    pendingRevokes.delete(entry)
    URL.revokeObjectURL(url)
  }, 1000)
  pendingRevokes.add(entry)
}

function stopAutoRefresh() {
  if (typeof timer === 'function') timer()
  timer = null
}
function startAutoRefresh() {
  if (!pageAlive) return
  stopAutoRefresh()
  if (auto.value) timer = startVisibleInterval(load, 6000)
}

watch(auto, (_on, _prev, onCleanup) => {
  if (!pageAlive) return
  startAutoRefresh()
  onCleanup(stopAutoRefresh)
})

onMounted(async () => {
  pageAlive = true
  await loadSources()
  if (!pageAlive) return
  await load(true)
  if (!pageAlive) return
  startAutoRefresh()
})
onUnmounted(() => {
  pageAlive = false
  loadGeneration += 1
  if (typeof timer === 'function') timer()
  timer = null
  for (const entry of pendingRevokes) {
    clearTimeout(entry.timer)
    URL.revokeObjectURL(entry.url)
  }
  pendingRevokes.clear()
})
</script>

<style scoped>
.log-viewer {
  white-space: pre-wrap;
  word-break: break-all;
  font-size: 11px;
  line-height: 1.5;
  max-height: 72vh;
  overflow: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  padding: 12px 14px;
  background: color-mix(in srgb, var(--header) 4%, var(--card));
  border: 1px solid var(--line);
  border-radius: var(--radius);
  box-shadow: inset 0 1px 3px rgba(0,0,0,.04);
  color: var(--txt);
  contain: layout style paint;
}
</style>
