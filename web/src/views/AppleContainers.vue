<template>
  <section>
    <h1>Apple container</h1>

    <section v-if="xiaomihub?.installed" class="xh-card">
      <div class="xh-head">
        <div class="xh-title">
          <h2>{{ t('apple_container.xh_title') }}</h2>
          <span
            class="badge"
            :class="{ ok: xiaomihub.state === 'ok', warn: xiaomihub.state === 'warn' }"
          >{{ xhStateLabel(xiaomihub.state) }}</span>
          <span v-if="xiaomihub.detail" class="xh-detail">{{ finiteText(xiaomihub.detail) }}</span>
        </div>
        <div class="actions">
          <a
            v-if="xiaomihub.urls?.geek_ui"
            class="btn-link"
            :href="hrefText(xiaomihub.urls.geek_ui)"
            :title="finiteText(xiaomihub.urls.geek_ui, '')"
            target="_blank"
            rel="noopener noreferrer"
          >{{ t('apple_container.xh_geek_ui') }} · {{ finiteText(hostPortLabel(xiaomihub.urls.geek_ui, 18086)) }}</a>
          <a
            v-if="xiaomihub.urls?.identity"
            class="btn-link"
            :href="hrefText(xiaomihub.urls.identity)"
            :title="finiteText(xiaomihub.urls.identity, '')"
            target="_blank"
            rel="noopener noreferrer"
          >{{ t('apple_container.xh_identity') }} · {{ finiteText(hostPortLabel(xiaomihub.urls.identity, 18088)) }}</a>
          <button type="button" :disabled="busy" @click="showXiaomiLogs">{{ t('docker.logs') }}</button>
          <button
            v-if="xiaomihub.state === 'stopped'"
            type="button"
            class="primary"
            :disabled="busy"
            @click="runXiaomiAction('start')"
          >{{ t('apple_container.start') }}</button>
          <template v-else>
            <button type="button" :disabled="busy" @click="runXiaomiAction('restart')">{{ t('apple_container.restart') }}</button>
            <button type="button" :disabled="busy" @click="runXiaomiAction('stop')">{{ t('apple_container.stop') }}</button>
          </template>
          <button type="button" :disabled="busy" @click="runXiaomiAction('rebuild')">{{ t('apple_container.rebuild') }}</button>
        </div>
      </div>
      <div class="xh-meta">
        <div>
          <span class="meta-label">{{ t('apple_container.xh_container') }}</span>
          <strong>{{ stateLabel(xiaomihub.container?.state) }}</strong>
        </div>
        <div>
          <span class="meta-label">{{ t('apple_container.xh_hostd') }}</span>
          <strong>
            {{ xiaomihub.hostd?.running ? t('apple_container.running') : t('apple_container.stopped') }}
            <template v-if="xiaomihub.hostd?.pid"> (PID {{ finiteN(xiaomihub.hostd.pid) }})</template>
          </strong>
        </div>
        <div>
          <span class="meta-label">{{ t('apple_container.xh_role') }}</span>
          <strong>{{ finiteText(xiaomihub.role) }}</strong>
        </div>
        <div v-if="xiaomihub.primary?.ip">
          <span class="meta-label">{{ t('apple_container.xh_primary') }}</span>
          <strong>
            {{ finiteText(xiaomihub.primary.ip) }}:{{ finiteText(xiaomihub.primary.port ?? 18883) }}
            <template v-if="xiaomihub.primary.did"> · DID {{ finiteText(xiaomihub.primary.did) }}</template>
            <template v-if="xiaomihub.primary.priority"> · P{{ finiteText(xiaomihub.primary.priority) }}</template>
          </strong>
        </div>
        <div v-if="xiaomihub.production_seen?.ip">
          <span class="meta-label">{{ t('apple_container.xh_seen') }}</span>
          <strong>
            {{ finiteText(xiaomihub.production_seen.ip) }}
            <template v-if="xiaomihub.production_seen.age_s != null">
              ({{ t('apple_container.xh_seconds_ago', { s: finiteText(xiaomihub.production_seen.age_s) }) }})
            </template>
          </strong>
        </div>
      </div>
    </section>

    <div class="toolbar">
      <button
        v-for="tab in tabs" :key="tab.id" type="button"
        :class="{ primary: tab.id === currentTab }"
        :aria-pressed="tab.id === currentTab" :disabled="busy"
        @click="selectTab(tab.id)"
      >{{ t(tab.label) }}</button>
      <button type="button" :disabled="busy" @click="load(true)">{{ t('common.refresh') }}</button>
    </div>
    <!-- Rendered above the table, not instead of it: a failed action or refresh must
         not blank rows the operator is still reading, and must offer a retry. -->
    <LoadFailure v-if="error" :detail="error" :retry="() => load(true)" :busy="busy" />
    <SkeletonLoader v-if="!loaded && !error" :cols="5" :rows="4" />
    <p v-else-if="loaded && !rows.length" class="placeholder">{{ t('apple_container.empty') }}</p>
    <div v-else-if="rows.length" class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{{ t('common.name') }}</th>
            <template v-if="currentTab === 'containers'">
              <th>{{ t('docker.images') }}</th>
              <th>{{ t('common.status') }}</th>
              <th>{{ t('docker.network') }}</th>
              <th>{{ t('docker.cpu_mem') }}</th>
              <th>{{ t('common.actions') }}</th>
            </template>
            <th v-else>{{ t('apple_container.details') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="row in rows" :key="finiteText(row.name)">
            <td>{{ finiteText(row.name) }}</td>
            <template v-if="currentTab === 'containers'">
              <td>{{ finiteText(row.image) }}</td>
              <td><span class="badge" :class="{ ok: row.state === 'running' }">{{ stateLabel(row.state) }}</span></td>
              <td>{{ [...asArray(row.networks), ...asArray(row.addresses)].map(value => finiteText(value, '')).filter(Boolean).join(' · ') || '—' }}</td>
              <td>{{ formatCpuMem(row) }}</td>
              <td class="actions">
                <button type="button" :disabled="busy" @click="showLogs(row.name)">{{ t('docker.logs') }}</button>
                <button
                  v-if="row.state === 'running'"
                  type="button" :disabled="busy" @click="restart(row)"
                >{{ t('apple_container.restart') }}</button>
                <button
                  v-if="row.state === 'running' || row.state === 'stopped'"
                  type="button" :disabled="busy" @click="toggle(row)"
                >{{ t(row.state === 'running' ? 'apple_container.stop' : 'apple_container.start') }}</button>
              </td>
            </template>
            <td v-else>{{ finiteText(row.detail) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <section v-if="logs" class="log-panel">
      <div class="toolbar">
        <h2>{{ finiteText(logs.name) }} · {{ t('docker.logs') }}</h2>
        <button type="button" @click="logs = null">{{ t('common.close') }}</button>
      </div>
      <pre role="log" tabindex="0" aria-live="polite">{{ finiteText(logs.text, '') || t('apple_container.empty') }}</pre>
    </section>
  </section>
</template>

<script setup>
import { onMounted, onUnmounted, ref } from 'vue'
import {
  appleAction,
  appleInventory,
  appleLogs,
  appleXiaomiHubAction,
  appleXiaomiHubLogs,
  appleXiaomiHubStatus,
} from '../api/client.js'
import { asArray, finiteN, finiteText, hrefText } from '../lib/finite.js'
import { startVisibleInterval } from '../lib/poll.js'
import { injectI18n } from '../i18n/index.js'
import LoadFailure from '../components/LoadFailure.vue'
import SkeletonLoader from '../components/SkeletonLoader.vue'

const { t } = injectI18n()
const tabs = [
  { id: 'containers', label: 'docker.containers' },
  { id: 'image', label: 'docker.images' },
  { id: 'volume', label: 'docker.volumes' },
  { id: 'network', label: 'docker.networks' },
]
const currentTab = ref('containers')
const rows = ref([])
const xiaomihub = ref(null)
const logs = ref(null)
const busy = ref(false)
const error = ref('')
// False until the current tab's inventory has been read once; without it the
// first load rendered "nothing here" (and a failed one did too).
const loaded = ref(false)
let loadGeneration = 0
// Replies that land after the user left the page must not write refs on the
// dead instance (same guard as Containers.vue).
let pageAlive = true
let timer = null

function formatCpuMem(row) {
  const cpu = row.cpu_pct != null
    ? finiteText(row.cpu_pct)
    : (row.cpus != null ? String(finiteN(row.cpus)) : '—')
  const mem = row.memory_used != null && row.memory
    ? `${Math.round(finiteN(row.memory_used, 0) / 1048576)} / ${Math.round(finiteN(row.memory, 0) / 1048576)} MiB`
    : (row.memory ? `${Math.round(finiteN(row.memory, 0) / 1048576)} MiB` : '—')
  return `${cpu} / ${mem}`
}

function stateLabel(state) {
  if (state === 'running') return t('apple_container.running')
  if (state === 'stopped') return t('apple_container.stopped')
  return finiteText(state)
}

function xhStateLabel(state) {
  if (state === 'ok') return t('apple_container.running')
  if (state === 'warn') return t('apple_container.attention')
  return t('apple_container.stopped')
}

function hostPortLabel(url, fallbackPort) {
  try {
    const parsed = new URL(String(url || ''))
    if (parsed.host) return parsed.host
  } catch {}
  const host = typeof window !== 'undefined' && window.location?.hostname ? window.location.hostname : '127.0.0.1'
  return `${host}:${fallbackPort}`
}

function stripAnsi(text) {
  return String(text || '').replace(/\u001b\[[0-9;]*m/g, '')
}

async function request(task) {
  busy.value = true
  error.value = ''
  try {
    await task()
  } catch (err) {
    if (pageAlive) error.value = finiteText(err?.message || String(err), '')
  } finally {
    if (pageAlive) busy.value = false
  }
}

async function refreshRows(force = false, includeXiaomi = true) {
  const generation = ++loadGeneration
  const [inv, xh] = await Promise.all([
    appleInventory(currentTab.value, force),
    includeXiaomi ? appleXiaomiHubStatus(force).catch(() => null) : Promise.resolve(null),
  ])
  // A slower answer for the tab the user already left must not overwrite this one.
  if (!pageAlive || generation !== loadGeneration) return
  rows.value = asArray(inv.items)
  loaded.value = true
  if (xh) xiaomihub.value = xh
}

function load(force = false, includeXiaomi = true) {
  return request(() => refreshRows(force, includeXiaomi))
}

async function pollInventory() {
  if (busy.value) return
  try {
    await refreshRows(false, currentTab.value === 'containers' || !xiaomihub.value)
    if (pageAlive) error.value = ''
  } catch (err) {
    if (pageAlive) error.value = finiteText(err?.message || String(err), '')
    return false
  }
}

function selectTab(tab) {
  if (currentTab.value === tab) return
  currentTab.value = tab
  rows.value = []
  loaded.value = false
  logs.value = null
  return load(false, tab === 'containers' || !xiaomihub.value)
}

function showLogs(name) {
  return request(async () => {
    const { logs: output } = await appleLogs(name)
    if (!pageAlive) return
    logs.value = { name, text: stripAnsi(output) }
  })
}

function showXiaomiLogs() {
  return request(async () => {
    const { logs: output } = await appleXiaomiHubLogs(80)
    if (!pageAlive) return
    logs.value = { name: 'XiaomiHub', text: stripAnsi(output) }
  })
}

function runXiaomiAction(action) {
  if (action === 'stop' && !window.confirm(t('apple_container.confirm_stop', { name: 'XiaomiHub' }))) return
  if (action === 'restart' && !window.confirm(t('apple_container.confirm_restart', { name: 'XiaomiHub' }))) return
  if (action === 'rebuild' && !window.confirm(t('apple_container.confirm_rebuild', { name: 'XiaomiHub' }))) return
  return request(async () => {
    await appleXiaomiHubAction(action)
    await refreshRows(true)
  })
}

function restart(row) {
  if (!window.confirm(t('apple_container.confirm_restart', { name: row.name }))) return
  return request(async () => {
    await appleAction(row.name, 'restart')
    await refreshRows(true)
  })
}

function toggle(row) {
  const stopping = row.state === 'running'
  if (stopping && !window.confirm(t('apple_container.confirm_stop', { name: row.name }))) return
  return request(async () => {
    await appleAction(row.name, stopping ? 'stop' : 'start')
    await refreshRows(true)
  })
}

function onPtrRefresh() {
  void load(true)
}

onMounted(() => {
  pageAlive = true
  window.addEventListener('ptr-refresh', onPtrRefresh)
  void load(false)
  timer = startVisibleInterval(() => pollInventory(), 15000)
})
onUnmounted(() => {
  pageAlive = false
  loadGeneration += 1
  window.removeEventListener('ptr-refresh', onPtrRefresh)
  if (typeof timer === 'function') timer()
})
</script>

<style scoped>
.toolbar, .actions { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem; }
.toolbar { margin: .75rem 0; }
.table-wrap { overflow-x: auto; }
table { width: 100%; }
td:nth-child(2) { overflow-wrap: anywhere; }
.log-panel { margin-top: 1rem; }
.log-panel pre { max-height: 28rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
.xh-card { border: 1px solid var(--line); border-radius: 10px; padding: .85rem 1rem; margin: .75rem 0 1rem; background: var(--card, transparent); }
.xh-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: .75rem; }
.xh-title { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem; }
.xh-title h2 { margin: 0; font-size: 1.05rem; }
.xh-detail { color: var(--sub); font-size: .9rem; }
.xh-meta { display: flex; flex-wrap: wrap; gap: .75rem 1.5rem; margin-top: .75rem; font-size: .9rem; }
.meta-label { display: block; color: var(--sub); font-size: .78rem; }
.btn-link { display: inline-flex; align-items: center; padding: .35rem .65rem; border-radius: 6px; border: 1px solid var(--line); text-decoration: none; color: inherit; font-size: .88rem; }
</style>
