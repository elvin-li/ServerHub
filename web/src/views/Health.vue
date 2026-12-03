<template>
  <div>
    <div class="page-title">
      <h1>{{ t('pages.health') }}</h1>
      <span class="meta">{{ t('pages.health_meta') }} · {{ finiteText(data?.ts, '…') }}</span>
    </div>

    <div class="toolbar">
      <button class="primary" @click="load" :disabled="loading">{{ t('health.rescan') }}</button>
      <!-- role=status: these counts are the toolbar's answer to the Rescan
           click beside them, and they updated silently for a screen reader
           (Users toolbar-count pattern). -->
      <span class="meta hide-m" v-if="data?.summary" role="status" style="color:var(--sub)">
        {{ t('health.passed') }} {{ finiteN(recGet(recGet(data, 'summary'), 'ok')) }} · {{ t('health.warnings') }} {{ finiteN(recGet(recGet(data, 'summary'), 'warn')) }} · {{ t('health.errors') }} {{ finiteN(recGet(recGet(data, 'summary'), 'error')) }}
        · {{ finiteN(recGet(recGet(data, 'summary'), 'total')) }}
      </span>
      <span v-if="data" class="badge" :class="recGet(data, 'healthy') ? 'ok' : 'down'" style="margin-left:4px">
        {{ recGet(data, 'healthy') ? t('common.healthy') : t('common.issues') }}
      </span>
    </div>

    <LoadFailure v-if="loadError" :detail="loadError" :retry="load" :busy="loading" />
    <SkeletonLoader v-if="!loaded" variant="tiles" :rows="4" :span="3" :tile-height="34" style="margin-bottom:12px" />
    <div class="dash-grid" style="margin-bottom:12px" v-else-if="data?.summary">
      <div class="tile span-3">
        <h2>{{ t('health.passed') }}</h2>
        <div class="v" style="color:var(--ok-text)">{{ finiteN(recGet(recGet(data, 'summary'), 'ok')) }}</div>
      </div>
      <div class="tile span-3">
        <h2>{{ t('health.warnings') }}</h2>
        <div class="v" style="color:var(--warn-text)">{{ finiteN(recGet(recGet(data, 'summary'), 'warn')) }}</div>
      </div>
      <div class="tile span-3">
        <h2>{{ t('health.errors') }}</h2>
        <div class="v" style="color:var(--down-text)">{{ finiteN(recGet(recGet(data, 'summary'), 'error')) }}</div>
      </div>
      <div class="tile span-3">
        <h2>{{ t('health.overall') }}</h2>
        <!-- Spell the state, not an emoji alone: the issues arm was a bare
             "⚠️", announced as "warning sign" (or nothing) with no words and
             no locale parity with the healthy arm. -->
        <div class="v" style="font-size:16px">{{ recGet(data, 'healthy') ? '✅ ' + t('common.healthy') : '⚠️ ' + t('common.issues') }}</div>
      </div>
    </div>

    <div class="tabs">
      <button :class="{ active: filter==='all' }" :aria-pressed="filter === 'all'" @click="filter='all'">{{ t('common.all') }}</button>
      <button :class="{ active: filter==='issues' }" :aria-pressed="filter === 'issues'" @click="filter='issues'">{{ t('health.only_issues') }}</button>
      <button :class="{ active: filter==='error' }" :aria-pressed="filter === 'error'" @click="filter='error'">{{ t('health.errors') }}</button>
      <button :class="{ active: filter==='warn' }" :aria-pressed="filter === 'warn'" @click="filter='warn'">{{ t('health.warnings') }}</button>
      <!-- The tabs shrink the table below; announce the result like the text
           filters do (filterCounts.test.js) — a sighted user watches rows
           disappear, a screen-reader user otherwise hears nothing at all. -->
      <span class="meta-count" role="status" style="margin-left:auto;align-self:center">
        {{ finiteN(asArray(filtered).length) }} / {{ finiteN(asArray(recGet(data, 'checks')).length) }}
      </span>
    </div>

    <SkeletonLoader v-if="!loaded" :cols="5" :rows="7" :label="t('common.scanning')" />
    <!-- On a failed *first* load nothing was fetched, so the banner stands
         alone: the table used to render its column headers above nothing
         (the empty-row is loadError-suppressed), claiming a scan that never
         arrived.  Stale rows still stay on screen under the banner when a
         later rescan fails (the LoadFailure contract — Services pattern). -->
    <div v-else-if="asArray(recGet(data, 'checks')).length || !loadError" class="table-wrap">
      <table class="dense fit-m">
        <thead>
          <tr>
            <th style="width:36px"><span class="sr-only">{{ t('common.status_led') }}</span></th>
            <th>{{ t('health.check') }}</th>
            <th>{{ t('health.level') }}</th>
            <th class="col-hide-m">{{ t('health.detail') }}</th>
            <th class="col-hide-m">{{ t('health.fix') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="c in asArray(filtered)" :key="finiteText(recGet(c, 'id'))">
            <!-- aria-hidden: the LED repeats the Level badge's Pass/Warn/Error
                 text in colour only (same as the Users admin LED). -->
            <td><span class="led" :class="led(c)" aria-hidden="true"></span></td>
            <td>
              <strong>{{ finiteText(cell(c, 'name')) }}</strong>
              <div v-if="finiteText(cell(c, 'detail'), '')" class="show-m sub">{{ finiteText(cell(c, 'detail')) }}</div>
              <div v-if="recGet(c, 'fix') && !recGet(c, 'ok')" class="show-m sub">{{ finiteText(cell(c, 'fix')) }}</div>
            </td>
            <td>
              <span class="badge" :class="levelBadge(c)">{{ levelLabel(c) }}</span>
            </td>
            <td class="mono col-hide-m" style="max-width:320px;font-size:11px">{{ finiteText(cell(c, 'detail')) }}</td>
            <td class="col-hide-m" style="font-size:11px;color:var(--sub);max-width:280px">{{ recGet(c, 'fix') ? finiteText(cell(c, 'fix')) : (recGet(c, 'ok') ? '—' : '') }}</td>
          </tr>
          <tr v-if="!asArray(filtered).length && !loadError">
            <!-- A level tab that misses and a scan that produced no checks
                 are different answers: "no matching items" on an empty scan
                 hid that there is nothing to filter (Logs/Services split). -->
            <td colspan="5" class="empty-row">{{ loading ? t('common.scanning') : (asArray(recGet(data, 'checks')).length ? t('common.no_match') : t('health.empty')) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<script setup>
import { computed, inject, onMounted, onUnmounted, ref } from 'vue'
import { getHealthChecks } from '../api/client'
import { injectI18n } from '../i18n'
import { asArray, asRecord, recGet, finiteN, finiteText } from '../lib/finite'
import { backendText } from '../lib/backendText'
import { dockerStatusLabel } from '../lib/dockerStatus'
import SkeletonLoader from '../components/SkeletonLoader.vue'
import LoadFailure from '../components/LoadFailure.vue'

const toast = inject('toast')
const { t, errText } = injectI18n()
const data = ref(null)
const loading = ref(false)
const loaded = ref(false)
const loadError = ref('')
const filter = ref('all')
let pageAlive = true
let loadGeneration = 0

// name / detail / fix come with a dictionary key beside the English text
// (hub/health_i18n.py); the English text is the fallback. A container row's
// detail is docker's own Status line, which dockerStatus.js translates.
const rowText = backendText(t, errText)
const dockerStatus = dockerStatusLabel(t)
function cell(c, field) {
  const text = rowText(c, field)
  if (field === 'detail' && !recGet(c, 'detail_key') && String(recGet(c, 'id')).startsWith('immich_ct_')) {
    return dockerStatus(text)
  }
  return text
}

const filtered = computed(() => {
  const list = asArray(recGet(data.value, 'checks')).map((row) => asRecord(row))
  if (filter.value === 'all') return list
  if (filter.value === 'issues') return list.filter((c) => !recGet(c, 'ok'))
  if (filter.value === 'error') return list.filter((c) => !recGet(c, 'ok') && recGet(c, 'level') === 'error')
  if (filter.value === 'warn') return list.filter((c) => !recGet(c, 'ok') && recGet(c, 'level') === 'warn')
  return list
})

function led(c) {
  if (recGet(c, 'ok')) return 'on'
  if (recGet(c, 'level') === 'warn') return 'warn'
  return 'err'
}
function levelLabel(c) {
  if (recGet(c, 'ok')) return t('common.pass')
  if (recGet(c, 'level') === 'error') return t('common.error')
  if (recGet(c, 'level') === 'warn') return t('common.warn')
  return recGet(c, 'level')
}
function levelBadge(c) {
  if (recGet(c, 'ok')) return 'ok'
  if (recGet(c, 'level') === 'error') return 'down'
  if (recGet(c, 'level') === 'warn') return 'warn'
  return ''
}

async function load() {
  const generation = ++loadGeneration
  loading.value = true
  try {
    const next = asRecord(await getHealthChecks())
    if (generation !== loadGeneration || !pageAlive) return
    data.value = {
      ...next,
      summary: asRecord(recGet(next, 'summary')),
      checks: asArray(recGet(next, 'checks')).map((row) => asRecord(row)),
    }
    loadError.value = ''
  } catch (e) {
    if (generation !== loadGeneration || !pageAlive) return
    loadError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (generation === loadGeneration && pageAlive) {
      loading.value = false
      loaded.value = true
    }
  }
}

onMounted(() => {
  pageAlive = true
  void load()
})
onUnmounted(() => {
  pageAlive = false
  loadGeneration += 1
})
</script>
