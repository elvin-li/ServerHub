<template>
  <div>
    <div class="page-title">
      <h1>{{ t('pages.scheduler') }}</h1>
      <span class="meta">{{ t('pages.scheduler_meta') }}</span>
    </div>

    <div class="tabs">
      <button :class="{ active: tab === 'panel' }" :aria-pressed="tab === 'panel'" @click="tab = 'panel'">
        {{ t('sched.tab_panel') }}
      </button>
      <button :class="{ active: tab === 'system' }" :aria-pressed="tab === 'system'" @click="tab = 'system'">
        {{ t('sched.tab_system') }}
      </button>
    </div>

    <!-- ── panel jobs (user-defined cron) ─────────────────────────────── -->
    <div v-if="tab === 'panel'">
      <div class="toolbar">
        <button class="primary" @click="openCreate">{{ t('sched.new_job') }}</button>
        <button :disabled="jobsBusy" @click="loadJobs">{{ t('common.refresh') }}</button>
        <!-- role=status: the count is Refresh's (and the running-jobs poll's)
             only summary and changed silently for a screen reader — same
             treatment as the VMs title-meta and Users/Apps toolbar counts. -->
        <span class="meta" role="status" style="color:var(--sub)" v-if="jobsLoaded">{{ asArray(jobs).length }} {{ t('sched.jobs_count') }}</span>
      </div>

      <div class="tile" style="margin-bottom:12px;border-left:3px solid var(--accent)">
        <p style="font-size:12px;color:var(--sub);line-height:1.55;margin:0">{{ t('sched.panel_hint') }}</p>
      </div>

      <LoadFailure v-if="jobsError" :detail="jobsError" :retry="loadJobs" :busy="jobsBusy" />
      <SkeletonLoader v-if="!jobsLoaded" :cols="6" :rows="4" />
      <div v-else class="table-wrap">
        <table class="dense fit-m">
          <thead>
            <tr>
              <th>{{ t('sched.name') }}</th>
              <th class="col-hide-m">{{ t('sched.type') }}</th>
              <th class="col-hide-m">{{ t('sched.cron') }}</th>
              <th class="col-hide-m">{{ t('sched.next_run') }}</th>
              <th class="col-hide-m">{{ t('sched.last_run') }}</th>
              <th>{{ t('sched.enabled') }}</th>
              <th>{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="job in asArray(jobs)" :key="asRecord(job).id">
              <td>
                <strong>{{ finiteText(asRecord(job).name) }}</strong>
                <div class="show-m sub">{{ t(`sched.type_${asRecord(job).type}`) }} · {{ finiteText(asRecord(job).cron) }}</div>
                <div v-if="asRecord(job).enabled" class="show-m sub">{{ fmt(asRecord(job).next_run) }}</div>
                <div class="show-m sub">
                  <span v-if="asRecord(job).running">{{ t('sched.running') }}</span>
                  <span v-else-if="asRecord(job).last">{{ t(`sched.status_${asRecord(asRecord(job).last).status}`) }} · {{ fmt(asRecord(asRecord(job).last).ts) }}</span>
                  <span v-else>{{ t('sched.never') }}</span>
                </div>
              </td>
              <td class="col-hide-m"><span class="badge accent">{{ t(`sched.type_${asRecord(job).type}`) }}</span></td>
              <td class="mono col-hide-m" style="font-size:11px">{{ finiteText(asRecord(job).cron) }}</td>
              <td class="col-hide-m" style="font-size:12px">{{ asRecord(job).enabled ? fmt(asRecord(job).next_run) : '—' }}</td>
              <td class="col-hide-m">
                <span v-if="asRecord(job).running" class="badge warn">{{ t('sched.running') }}</span>
                <span v-else-if="asRecord(job).last" class="badge" :class="asRecord(asRecord(job).last).status === 'ok' ? 'ok' : 'warn'">
                  {{ t(`sched.status_${asRecord(asRecord(job).last).status}`) }} · {{ fmt(asRecord(asRecord(job).last).ts) }}
                </span>
                <span v-else class="meta">{{ t('sched.never') }}</span>
              </td>
              <td>
                <!-- Named per row, like the Services and Containers checkboxes:
                     a column of toggles all announced as "Enabled" cannot be
                     told apart in a screen reader's form-controls listing. -->
                <input type="checkbox" :checked="asRecord(job).enabled" :aria-label="t('sched.enable_name', { name: finiteText(asRecord(job).name) })"
                       @change="toggle(job, $event.target.checked, $event.target)" />
              </td>
              <td>
                <div class="btns" style="gap:4px">
                  <button class="tiny" :disabled="asRecord(job).running" @click="runNow(job)">{{ t('sched.run_now') }}</button>
                  <button class="tiny hide-m" @click="openRuns(job)">{{ t('sched.history') }}</button>
                  <button class="tiny" @click="openEdit(job)">{{ t('common.edit') }}</button>
                  <button class="tiny" @click="removeJob(job)">{{ t('common.delete') }}</button>
                </div>
              </td>
            </tr>
            <tr v-if="!asArray(jobs).length && !jobsError">
              <td colspan="7" class="empty-row">{{ t('sched.no_jobs') }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <!-- bridged system-managed schedules (read-only) -->
      <div v-if="asArray(systemJobs).length" class="tile" style="margin-top:12px">
        <h2 style="margin-top:0">{{ t('sched.managed_title') }}</h2>
        <p class="meta" style="font-size:11px;color:var(--sub)">{{ t('sched.managed_smart_hint') }}</p>
        <div class="table-wrap" style="margin-top:6px">
        <table class="dense fit-m">
          <tbody>
            <tr v-for="s in asArray(systemJobs)" :key="asRecord(s).id">
              <td>
                <strong>{{ finiteText(asRecord(s).name) }}</strong> <span class="badge">{{ t('sched.readonly') }}</span>
                <div class="show-m sub">{{ asRecord(s).enabled ? finiteText(asRecord(s).interval) : t('sched.disabled') }}{{ asRecord(s).enabled ? ' · ' + fmt(asRecord(s).next_run) : '' }}</div>
              </td>
              <td class="col-hide-m">{{ asRecord(s).enabled ? finiteText(asRecord(s).interval) : t('sched.disabled') }}</td>
              <td class="col-hide-m" style="font-size:12px">{{ asRecord(s).enabled ? fmt(asRecord(s).next_run) : '—' }}</td>
              <td><router-link class="btn tiny" to="/main">{{ t('sched.managed_edit_link') }}</router-link></td>
            </tr>
          </tbody>
        </table>
        </div>
      </div>
    </div>

    <!-- ── system tab: launchd timers (read-only, unchanged) ──────────── -->
    <div v-else>
      <div class="toolbar">
        <button class="primary" @click="load" :disabled="loading">{{ t('common.refresh') }}</button>
        <!-- role=status: the timer count is Refresh's only summary on this
             tab and changed silently — same rule as the panel-jobs count. -->
        <span class="meta" role="status" style="color:var(--sub)" v-if="data">{{ finiteN(data.count) }} {{ t('scheduler.timers') }}</span>
      </div>

      <div class="tile" style="margin-bottom:12px;border-left:3px solid var(--accent)">
        <p style="font-size:12px;color:var(--sub);line-height:1.55;margin:0">
          {{ t('scheduler.hint') }}
        </p>
      </div>

      <LoadFailure v-if="loadError" :detail="loadError" :retry="load" :busy="loading" />
      <SkeletonLoader v-if="!loaded" variant="tiles" :rows="3" :span="4" :tile-height="34" style="margin-bottom:12px" />
      <div class="dash-grid" style="margin-bottom:12px" v-else-if="data">
        <div class="tile span-4">
          <h2>{{ t('scheduler.timers') }}</h2>
          <div class="v">{{ finiteN(data.count) }}</div>
        </div>
        <div class="tile span-4">
          <h2>{{ t('scheduler.interval_type') }}</h2>
          <div class="v">{{ intervalCount }}</div>
          <div class="sub">StartInterval</div>
        </div>
        <div class="tile span-4">
          <h2>{{ t('scheduler.calendar_type') }}</h2>
          <div class="v">{{ calendarCount }}</div>
          <div class="sub">StartCalendarInterval</div>
        </div>
      </div>

      <div class="toolbar">
        <input v-model="q" type="text" :placeholder="t('scheduler.filter_ph')" style="min-width:200px" :aria-label="t('scheduler.filter_ph')" />
        <!-- role=status: the count is the only feedback the filter box gives,
             and it changed silently for a screen reader. Same pattern as the
             Services filter count. -->
        <span class="meta-count" role="status">{{ asArray(filtered).length }} / {{ asArray(asRecord(data).timers).length }}</span>
      </div>

      <SkeletonLoader v-if="!loaded" :cols="5" :rows="6" />
      <div v-else class="table-wrap">
        <table class="dense fit-m">
          <thead>
            <tr>
              <th>{{ t('scheduler.label') }}</th>
              <th>{{ t('common.type') }}</th>
              <th>{{ t('scheduler.interval') }}</th>
              <th class="col-hide-m">{{ t('scheduler.calendar') }}</th>
              <th class="col-hide-m">{{ t('scheduler.program') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in asArray(filtered)" :key="asRecord(row).label">
              <td class="mono">
                <strong>{{ finiteText(asRecord(row).label) }}</strong>
                <div v-if="formatCal(asRecord(row).calendar)" class="show-m sub">{{ formatCal(asRecord(row).calendar) }}</div>
                <div v-if="asRecord(row).program" class="show-m sub">{{ finiteText(asRecord(row).program) }}</div>
              </td>
              <td>
                <span class="badge accent">{{ asRecord(row).interval_sec ? t('scheduler.interval_type') : t('scheduler.calendar_type') }}</span>
              </td>
              <td>{{ asRecord(row).interval_sec ? formatInterval(asRecord(row).interval_sec) : '—' }}</td>
              <td class="mono col-hide-m" style="font-size:11px">{{ formatCal(asRecord(row).calendar) }}</td>
              <td class="mono col-hide-m" style="max-width:420px;overflow:hidden;text-overflow:ellipsis;font-size:11px" :title="finiteText(asRecord(row).program)">
                {{ finiteText(asRecord(row).program) }}
              </td>
            </tr>
            <!-- "None" was claimed even when the filter box was what emptied the
                 table; a host full of timers appeared to have none. -->
            <tr v-if="!asArray(filtered).length && !loadError">
              <td colspan="5" class="empty-row">
                {{ loading ? t('common.loading') : (q.trim() && asArray(asRecord(data).timers).length ? t('common.no_match') : t('common.none')) }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="toolbar" style="margin-top:12px">
        <router-link class="btn" to="/tools">{{ t('nav.tools') }}</router-link>
        <router-link class="btn" to="/maintenance">{{ t('nav.maintenance') }}</router-link>
      </div>
    </div>

    <!-- create / edit modal -->
    <div ref="formPanel" v-if="editorOpen" class="modal-bg" @click.self="closeEditor" role="presentation">
      <div class="modal" style="max-width:560px" role="dialog" aria-modal="true" aria-labelledby="sched-form-title">
        <div class="row" style="margin-bottom:10px">
          <span id="sched-form-title" class="name">{{ editing ? t('sched.edit_job') : t('sched.new_job') }}</span>
          <button class="tiny" @click="closeEditor">{{ t('common.close') }}</button>
        </div>
        <ScheduleJobForm :job="editing" :busy="jobsBusy" @save="saveJob" @cancel="closeEditor" />
      </div>
    </div>

    <!-- run history modal -->
    <div ref="runsPanel" v-if="runsFor" class="modal-bg" @click.self="runsFor = null" role="presentation">
      <div class="modal" style="max-width:640px" role="dialog" aria-modal="true" aria-labelledby="sched-runs-title">
        <div class="row" style="margin-bottom:10px">
          <span id="sched-runs-title" class="name">{{ t('sched.runs_title', { name: finiteText(asRecord(runsFor).name) }) }}</span>
          <button class="tiny" @click="runsFor = null">{{ t('common.close') }}</button>
        </div>
        <!-- role=alert: the history loads *after* the dialog already holds
             focus, so the panel-focus read never covers this failure. Same
             pattern as the Shares ACL read error. -->
        <div v-if="runsError" class="meta" role="alert" style="color:var(--down-text)">{{ finiteText(runsError) }}</div>
        <div v-else-if="!runsLoaded" class="meta">{{ t('common.loading') }}</div>
        <!-- role=status: the loading -> "no runs" flip is the whole outcome
             of an empty history and lands after the dialog already holds
             focus, so the panel-focus read never covers it — same as the
             PhotosHub empty pending state. -->
        <div v-else-if="!asArray(runs).length" class="meta" role="status">{{ t('sched.runs_empty') }}</div>
        <div v-for="(run, i) in asArray(runs)" :key="i" style="border:1px solid var(--line);border-radius:4px;padding:8px;margin-bottom:8px">
          <div style="font-size:12px;margin-bottom:4px">
            <span class="badge" :class="asRecord(run).status === 'ok' ? 'ok' : 'warn'">{{ t(`sched.status_${asRecord(run).status}`) }}</span>
            <span class="mono" style="margin-left:8px">{{ fmt(asRecord(run).ts) }}</span>
            <span class="meta" style="margin-left:8px">{{ t('sched.col_duration') }}: {{ withUnit(asRecord(run).duration, 's') }} · rc={{ finiteN(asRecord(run).rc) }} · {{ t(`sched.trigger_${asRecord(run).trigger}`) }}</span>
          </div>
          <pre v-if="asRecord(run).tail" class="log" style="max-height:160px;font-size:11px;margin:0">{{ finiteText(asRecord(run).tail) }}</pre>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, defineAsyncComponent, inject, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue'
import {
  createSchedulerJob,
  deleteSchedulerJob,
  enableSchedulerJob,
  getScheduler,
  getSchedulerJobRuns,
  getSchedulerJobs,
  runSchedulerJobNow,
  updateSchedulerJob,
} from '../api/client'
import { injectI18n } from '../i18n'
import { asArray, asRecord, finiteN, finiteText, fmtTs, jsonText, withUnit } from '../lib/finite'
import { useDismissable } from '../composables/useDismissable'
import SkeletonLoader from '../components/SkeletonLoader.vue'
import LoadFailure from '../components/LoadFailure.vue'
const ScheduleJobForm = defineAsyncComponent(() => import('../components/ScheduleJobForm.vue'))

const toast = inject('toast')
const { t } = injectI18n()
const tab = ref('panel')

// ── panel jobs state ─────────────────────────────────────────────────────
const jobs = shallowRef([])
const systemJobs = shallowRef([])
const jobsLoaded = ref(false)
const jobsBusy = ref(false)
const jobsError = ref('')
const editorOpen = ref(false)
const editing = shallowRef(null)
const runsFor = shallowRef(null)
const runs = shallowRef([])
const runsLoaded = ref(false)
const runsError = ref('')
const formPanel = ref(null)
const runsPanel = ref(null)
useDismissable(editorOpen, () => { editorOpen.value = false }, formPanel)
useDismissable(() => Boolean(runsFor.value), () => { runsFor.value = null }, runsPanel)

// Unmount alone cannot stop this loop: it only clears the *armed* timer, but a
// loadJobs() that was already in flight lands afterwards and re-arms — with a
// job still running, the unmounted page then polls the API every 7s forever.
let pollStopped = false
// Job-list reads overlap (a toggle's reload racing the running-jobs poll or a
// save); only the newest one may land, or an older reply puts back the row
// state the operator just changed.  Same counter for the history dialog: a
// slower reply for job A must not fill job B's dialog.
let jobsGeneration = 0
let runsGeneration = 0

function fmt(ts) {
  return fmtTs(ts)
}

function ingestJobRows(payload, field) {
  // Coerce payloads (`{jobs, system, types}` or bare list for `jobs`), rows, and
  // nested `last` status fail-closed. Do not wrap a Set as asArray.
  const rec = asRecord(payload)
  const fromEnvelope = asArray(rec[field])
  const list = fromEnvelope.length
    ? fromEnvelope
    : (field === 'system' ? [] : asArray(payload))
  return list.map((row) => {
    const job = { ...asRecord(row) }
    const last = job.last
    if (last != null && typeof last === 'object' && !Array.isArray(last)) {
      job.last = asRecord(last)
    } else if (last != null && typeof last === 'object') {
      job.last = null
    }
    return job
  })
}

async function loadJobs() {
  if (pollStopped) return
  const generation = ++jobsGeneration
  jobsBusy.value = true
  try {
    const d = await getSchedulerJobs()
    if (pollStopped || generation !== jobsGeneration) return
    jobs.value = ingestJobRows(d, 'jobs')
    systemJobs.value = ingestJobRows(d, 'system')
    jobsError.value = ''
    pollFailures = 0
  } catch (e) {
    if (pollStopped || generation !== jobsGeneration) return
    jobsError.value = finiteText(e.message || String(e), '')
    pollFailures += 1
  } finally {
    if (!pollStopped && generation === jobsGeneration) {
      jobsBusy.value = false
      jobsLoaded.value = true
    }
  }
  schedulePoll()
}

// While any job is running, refresh every few seconds so the "running" badge
// and last-run status update themselves; the timer stops as soon as nothing
// is running, so an idle page polls nothing.
let pollTimer = null
let pollPausedForHidden = false
// With the panel dead mid-run, the stale `running` flag keeps this loop alive
// forever — back it off like lib/poll.js (1.5^n, capped at 6x) instead of
// asking a host that is not answering every 7 seconds.
let pollFailures = 0
const POLL_MS = 7000
function pollDelay() {
  return Math.min(POLL_MS * Math.pow(1.5, pollFailures), POLL_MS * 6)
}
function onPollVisibility() {
  if (pollStopped || !pollPausedForHidden) return
  if (typeof document !== 'undefined' && document.hidden) return
  pollPausedForHidden = false
  loadJobs()
}
function schedulePoll() {
  if (pollStopped || pollTimer) return
  if (!asArray(jobs.value).some(j => asRecord(j).running)) return
  pollTimer = setTimeout(() => {
    pollTimer = null
    if (pollStopped) return
    // Pause without background wakeups while hidden; visibilitychange resumes.
    if (typeof document !== 'undefined' && document.hidden) {
      pollPausedForHidden = true
      return
    }
    pollPausedForHidden = false
    loadJobs()
  }, pollDelay())
}

onBeforeUnmount(() => {
  pollStopped = true
  pollPausedForHidden = false
  if (typeof document !== 'undefined') {
    document.removeEventListener('visibilitychange', onPollVisibility)
  }
  if (pollTimer) clearTimeout(pollTimer)
  pollTimer = null
})

function openCreate() {
  editing.value = null
  editorOpen.value = true
}

function openEdit(job) {
  editing.value = job
  editorOpen.value = true
}

function closeEditor() {
  editorOpen.value = false
  editing.value = null
}

async function saveJob(body) {
  jobsBusy.value = true
  try {
    if (editing.value) await updateSchedulerJob(asRecord(editing.value).id, body)
    else await createSchedulerJob(body)
    if (pollStopped) return
    toast('✅ ' + t('sched.saved'))
    closeEditor()
    await loadJobs()
  } catch (e) {
    if (pollStopped) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (!pollStopped) jobsBusy.value = false
  }
}

async function toggle(job, enabled, box) {
  try {
    await enableSchedulerJob(asRecord(job).id, enabled)
    if (pollStopped) return
    await loadJobs()
  } catch (e) {
    if (pollStopped) return
    // The reloaded row carries the same `enabled` as before, so Vue sees no
    // change and leaves the DOM checkbox in the state the server refused.
    if (box) box.checked = !enabled
    toast('❌ ' + finiteText(e.message))
    await loadJobs()
  }
}

async function runNow(job) {
  const rec = asRecord(job)
  const key = rec.type === 'stack_backup'
    ? 'backups.confirm_stack_run'
    : rec.type === 'rsync'
      ? 'backups.confirm_rsync_run'
      : 'sched.confirm_run'
  if (!confirm(t(key, { name: finiteText(rec.name) }))) return
  try {
    await runSchedulerJobNow(rec.id)
    if (pollStopped) return
    toast('✅ ' + t('sched.started', { name: finiteText(rec.name) }))
    await loadJobs()
  } catch (e) {
    if (pollStopped) return
    toast('❌ ' + finiteText(e.message))
  }
}

async function removeJob(job) {
  const rec = asRecord(job)
  if (!confirm(t('sched.confirm_delete', { name: finiteText(rec.name) }))) return
  try {
    await deleteSchedulerJob(rec.id)
    if (pollStopped) return
    toast('✅ ' + t('sched.deleted'))
    await loadJobs()
  } catch (e) {
    if (pollStopped) return
    toast('❌ ' + finiteText(e.message))
  }
}

async function openRuns(job) {
  const generation = ++runsGeneration
  runsFor.value = asRecord(job)
  runs.value = []
  runsLoaded.value = false
  runsError.value = ''
  try {
    const d = await getSchedulerJobRuns(asRecord(job).id, 30)
    if (pollStopped || generation !== runsGeneration) return
    runs.value = ingestJobRows(d, 'runs')
  } catch (e) {
    if (pollStopped || generation !== runsGeneration) return
    runsError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (!pollStopped && generation === runsGeneration) runsLoaded.value = true
  }
}

// ── launchd (system) tab state — unchanged read-only view ────────────────
const data = shallowRef(null)
const loading = ref(false)
const loaded = ref(false)
const loadError = ref('')
const q = ref('')

const intervalCount = computed(() =>
  asArray(asRecord(data.value).timers).filter(t => asRecord(t).interval_sec).length
)
const calendarCount = computed(() =>
  asArray(asRecord(data.value).timers).filter(t => asRecord(t).calendar && !asRecord(t).interval_sec).length
    || asArray(asRecord(data.value).timers).filter(t => asRecord(t).calendar).length
)

const filtered = computed(() => {
  const list = asArray(asRecord(data.value).timers)
  const qq = q.value.trim().toLowerCase()
  if (!qq) return list
  return list.filter(t => {
    const rec = asRecord(t)
    return String(rec.label ?? '').toLowerCase().includes(qq)
    || String(rec.program ?? '').toLowerCase().includes(qq)
  })
})

function formatInterval(sec) {
  const n = Number(sec)
  if (!Number.isFinite(n) || n < 0) return '—'
  if (n >= 86400) return t('scheduler.unit_days', { n: Math.round(n / 86400), sec: n })
  if (n >= 3600) return t('scheduler.unit_hours', { n: Math.round(n / 3600), sec: n })
  if (n >= 60) return t('scheduler.unit_minutes', { n: Math.round(n / 60), sec: n })
  return `${n}s`
}
function formatCal(c) {
  if (!c) return '—'
  if (typeof c === 'object') return jsonText(c)
  return finiteText(c)
}

async function load() {
  loading.value = true
  try {
    const next = await getScheduler()
    if (pollStopped) return
    data.value = asRecord(next)
    loadError.value = ''
  } catch (e) {
    if (pollStopped) return
    loadError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (!pollStopped) {
      loading.value = false
      loaded.value = true
    }
  }
}

onMounted(() => {
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onPollVisibility)
  }
  loadJobs()
  load()
})
</script>
