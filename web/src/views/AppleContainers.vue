<template>
  <section>
    <h1>Apple container</h1>

    <!-- Engine + storage status bar (loaded best-effort alongside inventory) -->
    <div v-if="systemInfo" class="apple-sys-bar">
      <div class="apple-sys-left">
        <span class="badge" :class="{ ok: systemInfo.engine_up }">
          {{ systemInfo.engine_up ? t('apple_container.engine_running') : t('apple_container.engine_stopped') }}
        </span>
        <span v-if="systemInfo.builder" class="badge">
          {{ systemInfo.builder.running ? t('apple_container.builder_running') : t('apple_container.builder_stopped') }}
        </span>
        <span v-for="d in asArray(systemInfo.df?.lines)" :key="finiteText(d.type)" class="mono apple-df-chip">
          {{ finiteText(d.type) }}: {{ finiteText(d.size) }} ({{ finiteText(d.active) }}/{{ finiteText(d.total) }})
        </span>
      </div>
      <div class="apple-sys-actions">
        <button
          type="button"
          class="tiny"
          :disabled="busy"
          @click="runSystemAction(systemInfo.engine_up ? 'stop' : 'start')"
        >{{ systemInfo.engine_up ? t('apple_container.stop_engine') : t('apple_container.start_engine') }}</button>
        <button
          type="button"
          class="tiny"
          :disabled="busy"
          @click="runSystemAction(systemInfo.builder?.running ? 'builder_stop' : 'builder_start')"
        >{{ systemInfo.builder?.running ? t('apple_container.builder_stop') : t('apple_container.builder_start') }}</button>
        <button
          type="button"
          class="tiny danger"
          :disabled="busy"
          @click="runPrune('system')"
        >{{ t('apple_container.prune_all') }}</button>
      </div>
    </div>

    <div class="toolbar">
      <button
        v-for="tab in tabs" :key="tab.id" type="button"
        :class="{ primary: tab.id === currentTab }"
        :aria-pressed="tab.id === currentTab" :disabled="busy"
        @click="selectTab(tab.id)"
      >{{ t(tab.label) }}</button>
      <button v-if="currentTab === 'containers'" type="button" class="primary" :disabled="busy" @click="showRunForm = !showRunForm">
        {{ t('apple_container.create_run') }}
      </button>
      <button type="button" :disabled="busy" @click="load(true)">{{ t('common.refresh') }}</button>
    </div>

    <!-- Run new Apple container panel -->
    <form v-if="currentTab === 'containers' && showRunForm" class="tile apple-inline-form" @submit.prevent="submitRunContainer">
      <input v-model="runForm.image" type="text" required :placeholder="t('apple_container.run_image_ph')" :aria-label="t('apple_container.run_image_ph')" />
      <input v-model="runForm.name" type="text" :placeholder="t('apple_container.run_name_ph')" :aria-label="t('apple_container.run_name_ph')" />
      <input v-model="runForm.ports" type="text" :placeholder="t('apple_container.run_ports_ph')" :aria-label="t('apple_container.run_ports_ph')" />
      <input v-model="runForm.volumes" type="text" :placeholder="t('apple_container.run_vols_ph')" :aria-label="t('apple_container.run_vols_ph')" />
      <button type="submit" class="primary" :disabled="busy || !runForm.image.trim()">{{ t('apple_container.start') }}</button>
      <button type="button" @click="showRunForm = false">{{ t('common.cancel') }}</button>
    </form>

    <!-- Tab-specific creation forms (Images / Volumes / Networks) -->
    <form v-if="currentTab === 'image'" class="tile apple-inline-form" @submit.prevent="submitPullImage">
      <input v-model="pullImageInput" type="text" required :placeholder="t('apple_container.image_pull_ph')" :aria-label="t('apple_container.image_pull_ph')" />
      <button type="submit" class="primary" :disabled="busy || !pullImageInput.trim()">{{ t('apple_container.image_pull') }}</button>
      <button type="button" class="danger" :disabled="busy" @click="runPrune('images')">{{ t('apple_container.prune_all') }}</button>
    </form>

    <form v-if="currentTab === 'volume'" class="tile apple-inline-form" @submit.prevent="submitCreateVolume">
      <input v-model="volumeForm.name" type="text" required :placeholder="t('apple_container.volume_name_ph')" :aria-label="t('apple_container.volume_name_ph')" />
      <input v-model="volumeForm.size" type="text" :placeholder="t('apple_container.volume_size_ph')" :aria-label="t('apple_container.volume_size_ph')" />
      <button type="submit" class="primary" :disabled="busy || !volumeForm.name.trim()">{{ t('apple_container.volume_create') }}</button>
      <button type="button" class="danger" :disabled="busy" @click="runPrune('volumes')">{{ t('apple_container.prune_all') }}</button>
    </form>

    <form v-if="currentTab === 'network'" class="tile apple-inline-form" @submit.prevent="submitCreateNetwork">
      <input v-model="networkForm.name" type="text" required :placeholder="t('apple_container.network_name_ph')" :aria-label="t('apple_container.network_name_ph')" />
      <input v-model="networkForm.subnet" type="text" :placeholder="t('apple_container.run_subnet_ph')" :aria-label="t('apple_container.run_subnet_ph')" />
      <button type="submit" class="primary" :disabled="busy || !networkForm.name.trim()">{{ t('apple_container.network_create') }}</button>
      <button type="button" class="danger" :disabled="busy" @click="runPrune('networks')">{{ t('apple_container.prune_all') }}</button>
    </form>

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
            <template v-else-if="currentTab === 'image'">
              <th>{{ t('apple_container.size') }}</th>
              <th>{{ t('apple_container.details') }}</th>
              <th>{{ t('common.actions') }}</th>
            </template>
            <template v-else-if="currentTab === 'network'">
              <th>{{ t('apple_container.details') }}</th>
              <th>{{ t('apple_container.gateway') }}</th>
              <th>{{ t('apple_container.mode') }}</th>
              <th>{{ t('common.actions') }}</th>
            </template>
            <template v-else>
              <th>{{ t('apple_container.details') }}</th>
              <th>{{ t('common.actions') }}</th>
            </template>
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
                  type="button" :disabled="busy" @click="openExec(row.name)"
                >{{ t('apple_container.exec') }}</button>
                <button type="button" :disabled="busy" @click="showInspect(row.name)">{{ t('apple_container.inspect') }}</button>
                <button
                  v-if="row.state === 'running'"
                  type="button" :disabled="busy" @click="restart(row)"
                >{{ t('apple_container.restart') }}</button>
                <button
                  v-if="row.state === 'running' || row.state === 'stopped'"
                  type="button" :disabled="busy" @click="toggle(row)"
                >{{ t(row.state === 'running' ? 'apple_container.stop' : 'apple_container.start') }}</button>
                <button type="button" class="danger" :disabled="busy" @click="deleteContainer(row)">{{ t('apple_container.remove') }}</button>
              </td>
            </template>
            <template v-else-if="currentTab === 'image'">
              <td class="mono">{{ formatImageSize(row.size_bytes) }}</td>
              <td class="mono">{{ finiteText(row.detail) }}</td>
              <td class="actions">
                <button type="button" class="danger" :disabled="busy" @click="deleteImage(row.name)">{{ t('apple_container.remove') }}</button>
              </td>
            </template>
            <template v-else-if="currentTab === 'network'">
              <td class="mono">{{ finiteText(row.detail) }}</td>
              <td class="mono">{{ finiteText(row.gateway) }}</td>
              <td>{{ finiteText(row.mode) }}</td>
              <td class="actions">
                <button
                  v-if="!row.builtin && row.name !== 'default'"
                  type="button"
                  class="danger"
                  :disabled="busy"
                  @click="deleteNetwork(row.name)"
                >{{ t('apple_container.remove') }}</button>
              </td>
            </template>
            <template v-else>
              <td>{{ finiteText(row.detail) }}</td>
              <td class="actions">
                <button type="button" class="danger" :disabled="busy" @click="deleteVolume(row.name)">{{ t('apple_container.remove') }}</button>
              </td>
            </template>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Exec command runner panel -->
    <section v-if="execState" class="log-panel tile">
      <div class="toolbar">
        <h2>{{ finiteText(execState.name) }} · {{ t('apple_container.exec') }}</h2>
        <button type="button" @click="execState = null">{{ t('common.close') }}</button>
      </div>
      <form class="apple-inline-form" @submit.prevent="submitExec">
        <input v-model="execState.cmd" type="text" required :placeholder="t('apple_container.exec_ph')" :aria-label="t('apple_container.exec_ph')" />
        <button type="submit" class="primary" :disabled="busy || !execState.cmd.trim()">{{ t('apple_container.run_exec') }}</button>
      </form>
      <pre v-if="execState.output !== null" role="log" tabindex="0" aria-live="polite">{{ finiteText(execState.output, '') || t('apple_container.empty') }}</pre>
    </section>

    <!-- Inspect JSON panel -->
    <section v-if="inspectData" class="log-panel tile">
      <div class="toolbar">
        <h2>{{ finiteText(inspectData.name) }} · {{ t('apple_container.inspect') }}</h2>
        <button type="button" @click="inspectData = null">{{ t('common.close') }}</button>
      </div>
      <pre role="log" tabindex="0" aria-live="polite">{{ inspectData.json }}</pre>
    </section>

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
import { onMounted, onUnmounted, reactive, ref, shallowRef } from 'vue'
import {
  appleAction,
  appleInventory,
  appleLogs,
  appleSystem,
  appleSystemAction,
  containerAction,
  createNetwork,
  createVolume,
  execContainer,
  inspectContainer,
  prune,
  pullImageApi,
  removeImage,
  removeNetwork,
  removeVolume,
  runContainer,
} from '../api/client.js'
import { asArray, finiteN, finiteText, jsonText } from '../lib/finite.js'
import { startVisibleInterval } from '../lib/poll.js'
import { parseList } from '../lib/formatHelpers.js'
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
const systemInfo = shallowRef(null)
const logs = shallowRef(null)
const inspectData = shallowRef(null)
const execState = ref(null)
const showRunForm = ref(false)
const pullImageInput = ref('')
const runForm = reactive({ image: '', name: '', ports: '', volumes: '' })
const volumeForm = reactive({ name: '', size: '' })
const networkForm = reactive({ name: '', subnet: '' })
const busy = ref(false)
const error = ref('')
const loaded = ref(false)
let loadGeneration = 0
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

function formatImageSize(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n <= 0) return '—'
  if (n >= 1073741824) return `${(n / 1073741824).toFixed(2)} GB`
  return `${(n / 1048576).toFixed(1)} MB`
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

async function refreshSystem() {
  if (typeof appleSystem !== 'function') return
  try {
    const info = await appleSystem()
    if (pageAlive && info && typeof info === 'object') {
      systemInfo.value = info
    }
  } catch {
    // Non-fatal: partial mocks or stopped container engine leave header clean.
  }
}

async function refreshRows(force = false) {
  const generation = ++loadGeneration
  const inv = await appleInventory(currentTab.value, force)
  if (!pageAlive || generation !== loadGeneration) return
  rows.value = asArray(inv.items)
  loaded.value = true
  void refreshSystem()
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
  inspectData.value = null
  execState.value = null
  return load(false)
}

function showLogs(name) {
  return request(async () => {
    const { logs: output } = await appleLogs(name)
    if (!pageAlive) return
    logs.value = { name, text: stripAnsi(output) }
  })
}

function showInspect(name) {
  return request(async () => {
    const data = await inspectContainer(name)
    if (!pageAlive) return
    inspectData.value = { name, json: jsonText(data, '{}') }
  })
}

function openExec(name) {
  execState.value = { name, cmd: '', output: null }
}

function submitExec() {
  if (!execState.value?.cmd?.trim()) return
  const target = execState.value.name
  const cmd = execState.value.cmd.trim()
  return request(async () => {
    const res = await execContainer(target, cmd)
    if (!pageAlive || !execState.value) return
    execState.value.output = stripAnsi(res?.output || '')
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

function deleteContainer(row) {
  if (!window.confirm(t('apple_container.confirm_remove', { name: row.name }))) return
  return request(async () => {
    await containerAction(row.name, 'rm')
    await refreshRows(true)
  })
}

function submitRunContainer() {
  if (!runForm.image.trim()) return
  return request(async () => {
    const res = await runContainer({
      image: runForm.image.trim(),
      name: runForm.name.trim() || null,
      ports: parseList(runForm.ports),
      volumes: parseList(runForm.volumes),
    })
    if (res && res.ok === false) throw new Error(res.message || res.error || 'run failed')
    showRunForm.value = false
    runForm.image = ''
    runForm.name = ''
    runForm.ports = ''
    runForm.volumes = ''
    await refreshRows(true)
  })
}

function submitPullImage() {
  const image = pullImageInput.value.trim()
  if (!image) return
  return request(async () => {
    const res = await pullImageApi(image)
    if (res && res.ok === false) throw new Error(res.message || 'pull failed')
    pullImageInput.value = ''
    await refreshRows(true)
  })
}

function deleteImage(name) {
  if (!window.confirm(t('apple_container.confirm_remove_image', { name }))) return
  return request(async () => {
    const res = await removeImage(name, true)
    if (res && res.ok === false) throw new Error(res.message || 'remove failed')
    await refreshRows(true)
  })
}

function submitCreateVolume() {
  const name = volumeForm.name.trim()
  if (!name) return
  const size = volumeForm.size.trim()
  return request(async () => {
    const res = await createVolume(name, size)
    if (res && res.ok === false) throw new Error(res.message || 'create failed')
    volumeForm.name = ''
    volumeForm.size = ''
    await refreshRows(true)
  })
}

function deleteVolume(name) {
  if (!window.confirm(t('apple_container.confirm_remove_volume', { name }))) return
  return request(async () => {
    const res = await removeVolume(name, false)
    if (res && res.ok === false) throw new Error(res.message || 'remove failed')
    await refreshRows(true)
  })
}

function submitCreateNetwork() {
  const name = networkForm.name.trim()
  if (!name) return
  const subnet = networkForm.subnet.trim()
  return request(async () => {
    const res = await createNetwork(name, subnet)
    if (res && res.ok === false) throw new Error(res.message || 'create failed')
    networkForm.name = ''
    networkForm.subnet = ''
    await refreshRows(true)
  })
}

function deleteNetwork(name) {
  if (!window.confirm(t('apple_container.confirm_remove_network', { name }))) return
  return request(async () => {
    const res = await removeNetwork(name)
    if (res && res.ok === false) throw new Error(res.message || 'remove failed')
    await refreshRows(true)
  })
}

function runPrune(kind) {
  if (!window.confirm(t('apple_container.confirm_prune', { kind }))) return
  return request(async () => {
    const res = await prune(kind)
    if (res && res.ok === false) throw new Error(res.message || 'prune failed')
    await refreshRows(true)
  })
}

function runSystemAction(action) {
  return request(async () => {
    await appleSystemAction({ action })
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
.apple-sys-bar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
  padding: 8px 12px; margin-bottom: 10px; background: var(--card);
  border: 1px solid var(--line); border-radius: var(--radius); font-size: 12px;
}
.apple-sys-left, .apple-sys-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.apple-df-chip { color: var(--sub); font-size: 11px; padding: 2px 6px; background: var(--bg); border-radius: var(--radius); }
.apple-inline-form {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 10px;
}
.apple-inline-form input { flex: 1; min-width: 140px; }
.table-wrap { overflow-x: auto; }
table { width: 100%; }
td:nth-child(2) { overflow-wrap: anywhere; }
.log-panel { margin-top: 1rem; }
.log-panel pre { max-height: 28rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
