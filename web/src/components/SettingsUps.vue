<!--
  UPS card of Settings -> notify tab: alert settings, the safe-shutdown policy (stack order, stop
  scripts, dry-run drill) and the pmset halt level. Self-contained; mounted as an async chunk when
  the notify tab first shows. It shares the page's `saving` flag through the `settingsSaving`
  context, so a save here still disables the other save buttons, and the reverse.
-->
<template>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.ups_alerts') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.ups_alerts_hint') }}</p>
    <!-- Not gated on !upsInfo: on a *re*-load failure the previously
         fetched status and form are still the best information available,
         so the banner renders above them instead of the failure being
         toast-only — the LoadFailure contract (Containers, Alerts, Users).
         A failed first load still renders the banner alone. -->
    <LoadFailure v-if="upsError" :detail="upsError" :retry="loadUps" />
    <div class="form-grid" v-if="upsInfo">
      <label>{{ t('settings.power_source') }}</label>
      <div>
        <span v-if="upsInfo.present" class="badge" :class="upsInfo.on_battery ? 'warn' : 'ok'">
          {{ asRecord(upsInfo).on_battery ? t('dashboard.ups_on_battery') : t('dashboard.ups_on_ac') }}
        </span>
        <span v-else class="sub">{{ t('settings.ups_none') }}</span>
        <span v-if="finiteN(upsInfo.battery_percent, null) != null" class="mono" style="margin-left:8px">
          {{ withUnit(upsInfo.battery_percent, '%') }}
        </span>
        <span v-if="upsPhase !== 'idle'" class="badge down" style="margin-left:8px">
          {{ upsPhase === 'engaged' ? t('settings.ups_phase_engaged') : t('settings.ups_phase_restoring') }}
        </span>
      </div>
      <label>{{ t('settings.ups_alerts_enable') }}</label>
      <input type="checkbox" v-model="upsForm.alerts_enabled" :aria-label="t('settings.ups_alerts_enable')" />
      <label>{{ t('settings.ups_low_pct') }}</label>
      <input v-model.number="upsForm.low_battery_pct" type="number" min="5" max="95" :aria-label="t('settings.ups_low_pct')" />
    </div>
    <div v-else-if="!upsError" class="sub">{{ t('common.loading') }}</div>

    <template v-if="upsInfo">
      <h2 class="section-title">{{ t('settings.ups_shutdown_title') }}</h2>
      <p class="hint" style="margin-top:0">{{ t('settings.ups_shutdown_hint') }}</p>
      <div class="form-grid">
        <label>{{ t('settings.ups_shutdown_enable') }}</label>
        <input type="checkbox" v-model="upsForm.shutdown.enabled" :aria-label="t('settings.ups_shutdown_enable')" />
        <label>{{ t('settings.ups_shutdown_pct') }}</label>
        <input v-model="upsForm.shutdown.trigger_pct" type="number" min="5" max="95"
               :placeholder="t('settings.ups_shutdown_empty_off')"
               :aria-label="t('settings.ups_shutdown_pct')" />
        <label>{{ t('settings.ups_shutdown_remaining') }}</label>
        <input v-model="upsForm.shutdown.trigger_remaining_min" type="number" min="1" max="720"
               :placeholder="t('settings.ups_shutdown_empty_off')"
               :aria-label="t('settings.ups_shutdown_remaining')" />
        <label>{{ t('settings.ups_shutdown_mode') }}</label>
        <select v-model="upsForm.shutdown.require_both" :aria-label="t('settings.ups_shutdown_mode')">
          <option :value="false">{{ t('settings.ups_shutdown_mode_any') }}</option>
          <option :value="true">{{ t('settings.ups_shutdown_mode_both') }}</option>
        </select>
        <label>{{ t('settings.ups_shutdown_stacks') }}</label>
        <div>
          <select v-model="upsForm.shutdown.stacksMode" :aria-label="t('settings.ups_shutdown_stacks')">
            <option value="all">{{ t('settings.ups_shutdown_stacks_all') }}</option>
            <option value="custom">{{ t('settings.ups_shutdown_stacks_custom') }}</option>
          </select>
          <div v-if="upsForm.shutdown.stacksMode === 'custom'" style="margin-top:6px">
            <div v-for="(row, i) in asArray(upsStackRows)" :key="finiteText(asRecord(row).id)" class="ups-pick-row">
              <!-- Named after the visible display name, not the raw stack
                   id: a screen reader hearing "stack:immich" cannot match
                   it to the "Immich" the row shows. -->
              <input type="checkbox" v-model="row.selected" :aria-label="finiteText(asRecord(row).name, '') || finiteText(asRecord(row).id)" />
              <span class="mono">
                {{ finiteText(asRecord(row).name) }}
                <span class="sub" v-if="asRecord(row).missing">· {{ t('settings.ups_shutdown_stack_missing') }}</span>
              </span>
              <button class="btn" :disabled="i === 0" :aria-label="t('settings.ups_move_up')"
                      @click="moveStackRow(i, -1)">↑</button>
              <button class="btn" :disabled="i === asArray(upsStackRows).length - 1" :aria-label="t('settings.ups_move_down')"
                      @click="moveStackRow(i, 1)">↓</button>
            </div>
            <p class="hint" style="margin:4px 0 0">{{ t('settings.ups_shutdown_order_hint') }}</p>
          </div>
        </div>
        <label v-if="asArray(upsScriptChoices).length">{{ t('settings.ups_shutdown_scripts') }}</label>
        <div v-if="asArray(upsScriptChoices).length">
          <div v-for="s in asArray(upsScriptChoices)" :key="finiteText(asRecord(s).id)" class="ups-pick-row">
            <!-- Same rule as the stack rows: the checkbox must carry the
                 name the row displays, not the machine id. -->
            <input type="checkbox" :value="asRecord(s).id" v-model="upsForm.shutdown.stop_scripts" :aria-label="finiteText(asRecord(s).name, '') || finiteText(asRecord(s).id)" />
            <span class="mono">{{ finiteText(asRecord(s).name) }}</span>
          </div>
        </div>
      </div>

      <div class="btns" style="margin-top:10px">
        <button class="primary" :disabled="saving" @click="saveUps">{{ t('common.save') }}</button>
        <button class="btn" :disabled="saving || drillBusy" @click="runDrill">
          {{ t('settings.ups_shutdown_drill') }}
        </button>
      </div>

      <div v-if="upsDrill" style="margin-top:10px" data-test="drill-result">
        <!-- role=status: this verdict is the whole outcome of the drill
             button press and lands silently after it — same treatment as
             the Scheduler run-history and PhotosHub empty states. The
             step rows below stay browsable rather than read in one go. -->
        <p class="hint" role="status" style="margin:0 0 6px">
          <template v-if="asRecord(upsDrill).would_trigger_now">
            {{ t('settings.ups_would_trigger', { reason: finiteText(asRecord(upsDrill).reason) }) }}
          </template>
          <template v-else>{{ t('settings.ups_would_not_trigger') }}</template>
        </p>
        <div v-for="s in asArray(asRecord(upsDrill).steps)" :key="asRecord(s).kind + ':' + asRecord(s).id"
             style="display:flex;align-items:center;gap:8px;padding:2px 0">
          <span class="badge" :class="asRecord(s).running ? 'warn' : ''">
            {{ asRecord(s).running ? t('settings.ups_step_stop') : t('settings.ups_step_skip') }}
          </span>
          <span class="mono">{{ finiteText(asRecord(s).name, '') || finiteText(asRecord(s).id) }}</span>
          <span class="sub">{{ asRecord(s).kind === 'stack' ? 'compose' : t('settings.ups_kind_service') }}</span>
        </div>
      </div>

      <p class="hint" v-if="upsLast" style="margin-top:10px" data-test="last-run">
        {{ t('settings.ups_last_trigger', { time: fmtUpsTs(asRecord(upsLast).engaged_at), reason: finiteText(asRecord(upsLast).reason) }) }}
        <template v-if="asRecord(upsLast).restored_at">
          · {{ t('settings.ups_last_restored', { time: fmtUpsTs(asRecord(upsLast).restored_at), n: asArray(asRecord(upsLast).restarted).length }) }}
        </template>
        <template v-if="asArray(asRecord(upsLast).failed).length">
          · {{ t('settings.ups_last_failed', { ids: asArray(asRecord(upsLast).failed).map(n => finiteText(n, '')).filter(Boolean).join(', ') }) }}
        </template>
      </p>

      <h2 class="section-title">{{ t('settings.ups_halt_title') }}</h2>
      <p class="hint" style="margin-top:0">{{ t('settings.ups_halt_hint') }}</p>
      <div class="form-grid">
        <label>{{ t('settings.ups_halt_current') }}</label>
        <div class="mono">
          <template v-if="upsInfo.halt_levels">
            <span v-if="finiteN(upsInfo.halt_levels.haltlevel, null) != null">haltlevel {{ withUnit(upsInfo.halt_levels.haltlevel, '%') }}</span>
            <span v-if="finiteN(upsInfo.halt_levels.haltafter, null) != null" style="margin-left:8px">haltafter {{ withUnit(upsInfo.halt_levels.haltafter, ' min') }}</span>
            <span v-if="finiteN(upsInfo.halt_levels.haltremain, null) != null" style="margin-left:8px">haltremain {{ withUnit(upsInfo.halt_levels.haltremain, ' min') }}</span>
          </template>
          <span v-else class="sub">{{ t('settings.ups_halt_none') }}</span>
        </div>
        <label>{{ t('settings.ups_halt_level') }}</label>
        <div>
          <input v-model.number="haltLevel" type="number" min="-1" max="95" style="width:90px"
                 :aria-label="t('settings.ups_halt_level')" />
          <button class="btn" style="margin-left:8px" :disabled="saving || haltLevel === null || haltLevel === ''"
                  @click="saveHalt">{{ t('settings.ups_halt_set') }}</button>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup>
import { computed, inject, onMounted, onUnmounted, ref } from 'vue'
import {
  getUps,
  getUpsShutdownPlan,
  putUpsHalt,
  putUpsSettings,
  runUpsShutdownDrill,
} from '../api/client'
import { injectI18n } from '../i18n'
import { asArray, asRecord, finiteN, finiteText, fmtTs, withUnit } from '../lib/finite'
import LoadFailure from './LoadFailure.vue'
import { useRetained, useSettingsAlive } from '../composables/useRetained'

const toast = inject('toast')
const { t } = injectI18n()
const { saving, beginSaving, endSaving } = inject('settingsSaving')

let pageAlive = true
// A write's reply lands while Settings is open, even after a switch to another tab
// unmounted this card: its data is retained, and a one-time secret or a save result
// must not be lost (they were not when this card lived in Settings.vue).
const writeAlive = useSettingsAlive(() => pageAlive)
// Each loader sequences its own reads; leaving the page invalidates the one in flight.
const readGenerations = Object.create(null)
function beginRead(key) {
  readGenerations[key] = (readGenerations[key] || 0) + 1
  return readGenerations[key]
}
function readCurrent(key, generation) {
  return pageAlive && readGenerations[key] === generation
}

// Data the card keeps while its tab is not showing (see useRetained).
const {
  upsInfo,
  upsError,
  upsForm,
  upsStackRows,
  upsPlan,
  upsDrill,
  haltLevel,
} = useRetained('SettingsUps', () => ({
  upsInfo: ref(null),
  upsError: ref(''),
  // shutdown.trigger_* hold '' for "condition off" (the inputs are cleared, not
  // zeroed); the empty string becomes an explicit null on save.
  upsForm: ref({
    alerts_enabled: true,
    low_battery_pct: 20,
    shutdown: {
      enabled: false,
      trigger_pct: 25,
      trigger_remaining_min: '',
      require_both: false,
      stacksMode: 'all',
      stop_scripts: [],
    },
  }),
  // Full stack menu in stop order: configured entries first (their saved order),
  // then the rest of the catalog unticked. Rows move with the ↑/↓ buttons.
  upsStackRows: ref([]),
  upsPlan: ref(null),   // catalog + resolved plan from /api/ups/shutdown/plan
  upsDrill: ref(null),  // last drill result shown under the button
  haltLevel: ref(null),
}))

const drillBusy = ref(false)

let drillBusyGeneration = 0

const upsPhase = computed(() => upsInfo.value?.shutdown_state?.phase || 'idle')

const upsLast = computed(() => {
  const last = asRecord(asRecord(upsInfo.value).shutdown_state).last
  return last == null ? null : asRecord(last)
})

const upsScriptChoices = computed(() => asArray(asRecord(asRecord(upsPlan.value).catalog).scripts).map((s) => asRecord(s)))

function fmtUpsTs(ts) {
  return fmtTs(ts)
}

function moveStackRow(i, delta) {
  const rows = asArray(upsStackRows.value).slice()
  const j = i + delta
  if (j < 0 || j >= rows.length) return
  ;[rows[i], rows[j]] = [rows[j], rows[i]]
  upsStackRows.value = rows
}

function buildStackRows() {
  const catalog = asArray(asRecord(asRecord(upsPlan.value).catalog).stacks).map((s) => asRecord(s))
  const saved = asRecord(asRecord(asRecord(upsInfo.value).settings).shutdown).stacks
  const custom = Array.isArray(saved)
  const rows = []
  if (custom) {
    for (const id of asArray(saved)) {
      const hit = catalog.find((s) => s.id === id)
      rows.push(asRecord({ id, name: finiteText(hit?.name, '') || id, selected: true, missing: !hit }))
    }
  }
  for (const s of catalog) {
    if (!rows.some((r) => asRecord(r).id === s.id)) {
      rows.push(asRecord({ id: s.id, name: finiteText(s.name, '') || s.id, selected: !custom, missing: false }))
    }
  }
  upsStackRows.value = rows
}

function beginDrillBusy() {
  const generation = ++drillBusyGeneration
  drillBusy.value = true
  return generation
}

function endDrillBusy(generation) {
  if (generation === drillBusyGeneration && pageAlive) drillBusy.value = false
}

async function loadUps() {
  const generation = beginRead('ups')
  try {
    const next = asRecord(await getUps())
    if (!readCurrent('ups', generation)) return
    upsInfo.value = next
    upsError.value = ''
    const settings = asRecord(next.settings)
    const sd = asRecord(settings.shutdown)
    upsForm.value = {
      alerts_enabled: settings.alerts_enabled !== false,
      low_battery_pct: settings.low_battery_pct ?? 20,
      shutdown: {
        enabled: sd.enabled === true,
        trigger_pct: sd.trigger_pct ?? '',
        trigger_remaining_min: sd.trigger_remaining_min ?? '',
        require_both: sd.require_both === true,
        stacksMode: Array.isArray(sd.stacks) ? 'custom' : 'all',
        stop_scripts: [...asArray(sd.stop_scripts)],
      },
    }
  } catch (e) {
    if (!readCurrent('ups', generation)) return
    upsError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
    return
  }
  // Catalog for the stack/script pickers; enumeration is a docker round-trip,
  // so a failure degrades to "no pickers" rather than blocking the card.
  try {
    const plan = asRecord(await getUpsShutdownPlan())
    if (!readCurrent('ups', generation)) return
    upsPlan.value = {
      ...plan,
      catalog: {
        ...asRecord(plan.catalog),
        stacks: asArray(asRecord(plan.catalog).stacks).map((s) => asRecord(s)),
        scripts: asArray(asRecord(plan.catalog).scripts).map((s) => asRecord(s)),
      },
    }
  } catch {
    if (!readCurrent('ups', generation)) return
    upsPlan.value = null
  }
  if (!readCurrent('ups', generation)) return
  buildStackRows()
}

// '' (cleared input) → explicit null, meaning "this condition is off".
function numOrNull(v) {
  return v === '' || v === null || v === undefined ? null : Number(v)
}

async function saveUps() {
  const f = upsForm.value
  const shutdown = {
    enabled: f.shutdown.enabled,
    trigger_pct: numOrNull(f.shutdown.trigger_pct),
    trigger_remaining_min: numOrNull(f.shutdown.trigger_remaining_min),
    require_both: f.shutdown.require_both,
    stacks: f.shutdown.stacksMode === 'all'
      ? 'all'
      : asArray(upsStackRows.value).map((r) => asRecord(r)).filter((r) => r.selected).map((r) => r.id),
    stop_scripts: [...f.shutdown.stop_scripts],
  }
  // Same rule the server enforces (ups.policy_no_condition), said upfront.
  if (shutdown.enabled && shutdown.trigger_pct === null && shutdown.trigger_remaining_min === null) {
    toast('❌ ' + t('settings.ups_shutdown_need_condition'))
    return
  }
  const generation = beginSaving()
  try {
    const r = asRecord(await putUpsSettings({
      alerts_enabled: f.alerts_enabled,
      low_battery_pct: f.low_battery_pct,
      shutdown,
    }))
    if (!writeAlive()) return
    if (r.ups) upsInfo.value = asRecord(r.ups)
    buildStackRows()
    toast('✅ ' + t('common.save'))
  } catch (e) {
    if (!writeAlive()) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

async function runDrill() {
  const generation = beginDrillBusy()
  try {
    const next = asRecord(await runUpsShutdownDrill())
    if (!writeAlive()) return
    upsDrill.value = {
      ...next,
      steps: asArray(next.steps).map((s) => asRecord(s)),
    }
  } catch (e) {
    if (!writeAlive()) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endDrillBusy(generation)
  }
}

async function saveHalt() {
  if (!confirm(t('settings.ups_halt_confirm', { n: finiteN(haltLevel.value) }))) return
  const generation = beginSaving()
  try {
    const r = asRecord(await putUpsHalt({ haltlevel: Number(haltLevel.value) }))
    if (!writeAlive()) return
    if (r.ups) upsInfo.value = asRecord(r.ups)
    toast('✅ ' + t('settings.ups_halt_set'))
  } catch (e) {
    if (!writeAlive()) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

onMounted(() => {
  pageAlive = true
  loadUps()
})
onUnmounted(() => {
  pageAlive = false
  drillBusyGeneration += 1
})
</script>

<style scoped>
.form-grid {
  display: grid;
  grid-template-columns: 130px 1fr;
  gap: 10px 14px;
  align-items: center;
  font-size: 13px;
}

.form-grid label { color: var(--sub); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: .3px; }

.form-grid input[type=text],
.form-grid input[type=password],
.form-grid input[type=number] { width: 100%; }

.hint { margin-top: 12px; color: var(--sub); font-size: 12px; line-height: 1.55; }

.ups-pick-row { display: flex; align-items: center; gap: 6px; padding: 2px 0; flex-wrap: wrap; }

.ups-pick-row .mono { flex: 1; min-width: 0; overflow-wrap: anywhere; }

@media (max-width: 640px) {
  .form-grid { grid-template-columns: 1fr; gap: 5px; }
  .form-grid label { margin-top: 5px; }
}
</style>
