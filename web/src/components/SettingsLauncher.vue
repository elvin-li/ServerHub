<!--
  Panel launcher card (Settings -> panel tab): launchd status, open/login/restart/stop.
  Self-contained: it loads and refreshes its own status, and the restart wait loop
  lives here. Mounted as an async chunk when the panel tab first shows.
-->
<template>
  <div
    class="card launcher-card"
    role="region"
    aria-labelledby="launcher-title"
    :aria-busy="launcherBusy || launcherLoading"
  >
    <div class="launcher-header">
      <div>
        <h2 id="launcher-title" class="section-title launcher-title">{{ t('settings.launcher_title') }}</h2>
        <p class="hint launcher-hint">{{ t('settings.launcher_hint') }}</p>
      </div>
      <span v-if="launcher" class="launcher-overall" :class="asRecord(launcher).app_running && asRecord(launcher).panel_running ? 'is-ready' : 'is-idle'" aria-hidden="true">
        <span class="launcher-overall-dot"></span>
        {{ asRecord(launcher).app_running && asRecord(launcher).panel_running ? t('common.running') : t('common.off') }}
      </span>
    </div>
    <p v-if="launcher" class="sr-only" role="status" aria-live="polite" aria-atomic="true">
      {{ t('settings.launcher_app') }}: {{ asRecord(launcher).app_installed ? t('settings.launcher_installed') : t('settings.launcher_not_installed') }};
      {{ t('settings.launcher_menu_bar') }}: {{ asRecord(launcher).app_running ? t('common.running') : t('common.off') }};
      {{ t('settings.launcher_panel_service') }}: {{ asRecord(launcher).panel_running ? t('common.running') : t('common.stopped') }};
      {{ t('settings.launcher_login') }}: {{ asRecord(launcher).login_enabled ? t('common.on') : t('common.off') }}
    </p>
    <div v-if="launcher" class="launcher-content">
      <dl class="launcher-status-grid">
        <div class="launcher-status-item">
          <dt>{{ t('settings.launcher_app') }}</dt>
          <dd><span class="badge" :class="asRecord(launcher).app_installed ? 'ok' : 'down'">{{ asRecord(launcher).app_installed ? t('settings.launcher_installed') : t('settings.launcher_not_installed') }}</span></dd>
        </div>
        <div class="launcher-status-item">
          <dt>{{ t('settings.launcher_menu_bar') }}</dt>
          <dd><span class="badge" :class="asRecord(launcher).app_running ? 'ok' : 'warn'">{{ asRecord(launcher).app_running ? t('common.running') : t('common.off') }}</span></dd>
        </div>
        <div class="launcher-status-item">
          <dt>{{ t('settings.launcher_panel_service') }}</dt>
          <dd><span class="badge" :class="asRecord(launcher).panel_running ? 'ok' : 'down'">{{ asRecord(launcher).panel_running ? t('common.running') : t('common.stopped') }}</span></dd>
        </div>
        <div class="launcher-status-item">
          <dt>{{ t('settings.launcher_login') }}</dt>
          <dd><span class="badge" :class="asRecord(launcher).login_enabled ? 'ok' : 'warn'">{{ asRecord(launcher).login_enabled ? t('common.on') : t('common.off') }}</span></dd>
        </div>
      </dl>
      <div class="launcher-path">
        <span class="launcher-path-label">{{ t('settings.launcher_path') }}</span>
        <code class="launcher-path-value">{{ finiteText(launcher.app_path) }}</code>
      </div>
    </div>
    <LoadFailure v-else-if="launcherError" :detail="launcherError" :retry="loadLauncher" :busy="launcherLoading" />
    <div v-else-if="launcherLoading" class="placeholder launcher-placeholder" role="status" aria-live="polite">{{ t('common.loading') }}</div>
    <div v-else class="placeholder launcher-placeholder launcher-unavailable" role="status" aria-live="polite">
      {{ t('settings.launcher_unavailable') }}
    </div>
    <div class="launcher-actions" role="group" :aria-label="t('settings.launcher_actions')">
      <button class="primary" :disabled="launcherBusy || launcherLoading || !launcher?.app_installed" @click="runLauncher('open')">{{ t('settings.launcher_open') }}</button>
      <button :disabled="launcherBusy || launcherLoading || !launcher?.app_installed" @click="runLauncher('login')">
        {{ asRecord(launcher).login_enabled ? t('settings.launcher_disable_login') : t('settings.launcher_enable_login') }}
      </button>
      <button :disabled="launcherBusy || launcherLoading || !launcher?.panel_registered" @click="runLauncher('restart')">{{ t('settings.launcher_restart') }}</button>
      <button :disabled="launcherBusy || launcherLoading || !launcher?.panel_running" @click="runLauncher('stop')">{{ t('settings.launcher_stop') }}</button>
      <button :disabled="launcherBusy || launcherLoading" @click="loadLauncher">{{ t('common.refresh') }}</button>
    </div>
  </div>
</template>

<script setup>
import { inject, onMounted, onUnmounted, ref } from 'vue'
import {
  controlPanelService,
  getLauncherStatus,
  openLauncherApp,
  setLauncherLogin,
} from '../api/client'
import { injectI18n } from '../i18n'
import { asRecord, finiteText } from '../lib/finite'
import LoadFailure from './LoadFailure.vue'
import { useRetained, useSettingsAlive } from '../composables/useRetained'

const toast = inject('toast')
const { t } = injectI18n()

let pageAlive = true
// A write's reply lands while Settings is open, even after a switch to another tab
// unmounted this card: its data is retained, and a one-time secret or a save result
// must not be lost (they were not when this card lived in Settings.vue).
const writeAlive = useSettingsAlive(() => pageAlive)

// Data the card keeps while its tab is not showing (see useRetained).
const {
  launcher,
  launcherError,
} = useRetained('SettingsLauncher', () => ({
  launcher: ref(null),
  launcherError: ref(''),
}))

const launcherBusy = ref(false)

const launcherLoading = ref(false)

let launcherLoadRequest = 0

let launcherBusyGeneration = 0

function beginLauncherBusy() {
  const generation = ++launcherBusyGeneration
  launcherBusy.value = true
  return generation
}

function endLauncherBusy(generation) {
  if (generation === launcherBusyGeneration && pageAlive) launcherBusy.value = false
}

async function loadLauncher() {
  if (!pageAlive) return
  const request = ++launcherLoadRequest
  launcherLoading.value = true
  launcherError.value = ''
  try {
    const status = asRecord(await getLauncherStatus())
    if (request !== launcherLoadRequest || !pageAlive) return
    launcher.value = status
    launcherError.value = ''
  } catch (e) {
    if (request !== launcherLoadRequest || !pageAlive) return
    launcherError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (request === launcherLoadRequest && pageAlive) launcherLoading.value = false
  }
}

const sleepTimers = new Set()
const sleep = ms => new Promise(resolve => {
  const entry = {
    id: 0,
    done() {
      sleepTimers.delete(entry)
      resolve()
    },
  }
  entry.id = setTimeout(entry.done, ms)
  sleepTimers.add(entry)
})

/** Wait for the panel to answer again after it restarts itself.
 *
 * A cold start measured 8.5s on an idle host and can pass a minute when the
 * machine is loaded, so the fixed 1.4s wait this replaces always read the
 * status of a socket that was not listening yet: the restart succeeded and the
 * UI reported it as a failure every single time.
 */
async function waitForPanelRestart() {
  // The API deliberately keeps answering for ~0.6s so its response reaches the
  // browser before launchd replaces the job, and the old worker drains its
  // connections after that.  Polling before it has actually gone would read
  // the process being torn down and call the restart finished.
  await sleep(3000)
  if (!pageAlive) return null
  const deadline = Date.now() + 150000
  while (pageAlive && Date.now() < deadline) {
    try {
      const status = asRecord(await getLauncherStatus())
      if (status.panel_running) return status
    } catch {
      // Expected for as long as nothing is listening.
    }
    await sleep(1500)
  }
  return null
}

async function runLauncher(action) {
  if (['restart', 'stop'].includes(action) && !confirm(t(`settings.launcher_${action}_confirm`))) return
  const generation = beginLauncherBusy()
  try {
    let result
    if (action === 'open') result = asRecord(await openLauncherApp())
    else if (action === 'login') result = asRecord(await setLauncherLogin(!asRecord(launcher.value).login_enabled))
    else result = asRecord(await controlPanelService(action))
    if (!writeAlive()) return
    if (!result.ok) throw new Error(softText(result))
    toast('✅ ' + (finiteText(result.message, '') || t('common.ok')))
    if (action === 'stop') {
      // The API intentionally disappears after accepting this command, so do
      // not leave the last green status visible or try to poll a stopped panel.
      launcher.value = {
        ...launcher.value,
        panel_running: false,
        panel_job_state: 'stopping',
      }
    } else if (action === 'restart') {
      launcher.value = {
        ...launcher.value,
        panel_running: false,
        panel_job_state: 'restarting',
      }
      const status = await waitForPanelRestart()
      if (!pageAlive) return
      if (status) {
        launcher.value = status
        toast('✅ ' + t('settings.launcher_restart_done'))
      } else {
        // Still not answering. The panel watchdog restarts a job that stays
        // unreachable, so say that rather than reporting a hard failure.
        toast('⚠️ ' + t('settings.launcher_restart_slow'))
        await loadLauncher()
      }
    } else {
      await sleep(300)
      if (!pageAlive) return
      await loadLauncher()
    }
  } catch (e) {
    if (!writeAlive()) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endLauncherBusy(generation)
  }
}

function softText(j, fallbackKey = 'common.fail') {
  if (j?.code) {
    const key = `err.${j.code}`
    const translated = t(key, j.params || {})
    if (translated !== key) return translated
  }
  return finiteText(j?.message, '') || t(fallbackKey)
}

onMounted(() => {
  pageAlive = true
  loadLauncher()
})
onUnmounted(() => {
  pageAlive = false
  launcherBusyGeneration += 1
  launcherLoadRequest += 1
  for (const entry of [...sleepTimers]) {
    clearTimeout(entry.id)
    entry.done()
  }
})
</script>

<style scoped>
.hint { margin-top: 12px; color: var(--sub); font-size: 12px; line-height: 1.55; }

.launcher-card { grid-column: 1 / -1; }

.launcher-card {
  position: relative;
  overflow: hidden;
  background:
    linear-gradient(135deg, color-mix(in srgb, var(--accent) 7%, transparent), transparent 42%),
    var(--card);
}

.launcher-card::before {
  content: '';
  position: absolute;
  inset: 0 0 auto;
  height: 3px;
  background: var(--logo-grad);
}

.launcher-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 20px;
}

.launcher-title { margin: 0; }

.launcher-hint { max-width: 680px; margin: 4px 0 0; }

.launcher-overall {
  display: inline-flex;
  flex: 0 0 auto;
  align-items: center;
  gap: 7px;
  min-height: 28px;
  padding: 5px 10px;
  border: 1px solid currentColor;
  border-radius: var(--radius-pill);
  font-size: 11px;
  font-weight: 700;
  letter-spacing: .2px;
  white-space: nowrap;
}

.launcher-overall.is-ready {
  color: var(--ok-text);
  background: color-mix(in srgb, var(--ok) 10%, transparent);
}

.launcher-overall.is-idle {
  color: var(--warn-text);
  background: color-mix(in srgb, var(--warn) 10%, transparent);
}

.launcher-overall-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: currentColor;
  box-shadow: 0 0 0 3px color-mix(in srgb, currentColor 16%, transparent);
}

.launcher-content { margin-top: 16px; }

.launcher-status-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
  margin: 0;
}

.launcher-status-item {
  min-width: 0;
  padding: 11px 12px;
  border: 1px solid var(--line);
  border-radius: max(4px, var(--radius));
  background: color-mix(in srgb, var(--bg) 62%, var(--card));
}

.launcher-status-item dt,
.launcher-path-label {
  color: var(--sub);
  font-size: 10px;
  font-weight: 700;
  letter-spacing: .45px;
  text-transform: uppercase;
}

.launcher-status-item dd { margin: 8px 0 0; }

.launcher-path {
  display: grid;
  grid-template-columns: 110px minmax(0, 1fr);
  align-items: center;
  gap: 12px;
  margin-top: 8px;
  padding: 9px 12px;
  border: 1px solid var(--line);
  border-radius: max(4px, var(--radius));
  background: color-mix(in srgb, var(--bg) 62%, var(--card));
}

.launcher-path-value {
  min-width: 0;
  overflow: hidden;
  color: var(--txt);
  font-size: 11px;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.launcher-placeholder { min-height: 112px; }

.launcher-actions {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 8px;
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--line);
}

.launcher-actions button { width: 100%; min-width: 0; min-height: 36px; }

@media (max-width: 900px) {
  .launcher-status-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .launcher-actions { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}

@media (max-width: 640px) {
  .launcher-header { flex-wrap: wrap; align-items: center; gap: 12px; }
  .launcher-status-grid { grid-template-columns: 1fr; }
  .launcher-path { grid-template-columns: 1fr; gap: 5px; }
  .launcher-path-value { overflow: visible; text-overflow: clip; white-space: normal; word-break: break-all; }
  .launcher-actions { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .launcher-actions button:last-child { grid-column: 1 / -1; }
}
</style>
