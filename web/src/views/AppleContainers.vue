<template>
  <section>
    <h1>Apple container</h1>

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
import { onMounted, onUnmounted, ref, shallowRef } from 'vue'
import {
  appleAction,
  appleInventory,
  appleLogs,
} from '../api/client.js'
import { asArray, finiteN, finiteText } from '../lib/finite.js'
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
const rows = shallowRef([])
const logs = shallowRef(null)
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

async function refreshRows(force = false) {
  const generation = ++loadGeneration
  const inv = await appleInventory(currentTab.value, force)
  // A slower answer for the tab the user already left must not overwrite this one.
  if (!pageAlive || generation !== loadGeneration) return
  rows.value = asArray(inv.items)
  loaded.value = true
}

function load(force = false) {
  return request(() => refreshRows(force))
}

async function pollInventory() {
  if (busy.value) return
  try {
    await refreshRows(false)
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
  return load(false)
}

function showLogs(name) {
  return request(async () => {
    const { logs: output } = await appleLogs(name)
    if (!pageAlive) return
    logs.value = { name, text: stripAnsi(output) }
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
</style>
