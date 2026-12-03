<!--
  Settings -> scheduler tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div class="two-col">
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.scheduler') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.scheduler_hint') }}</p>
    <!-- Same empty-vs-failed distinction as the Date & Time tab. -->
    <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
    <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
    <div class="form-grid" v-if="sysBundle?.scheduler">
      <label>{{ t('settings.timer_count') }}</label>
      <div>{{ finiteN(sysBundle.scheduler.count, 0) }}</div>
    </div>
    <div class="table-wrap" style="margin-top:10px" v-if="asArray(sysBundle?.scheduler?.timers).length">
    <table class="dense fit-m">
      <thead><tr><th>{{ t('common.name') }}</th><th>{{ t('settings.col_interval') }}</th></tr></thead>
      <tbody>
        <tr v-for="(tm, i) in asArray(asRecord(asRecord(sysBundle).scheduler).timers).slice(0, 15)" :key="i">
          <td class="mono" style="font-size:11px">{{ finiteText(asRecord(tm).label) }}</td>
          <td class="mono">{{ finiteN(asRecord(tm).interval, null) != null ? withUnit(asRecord(tm).interval, 's') : (asRecord(tm).calendar ? t('settings.interval_calendar') : '—') }}</td>
        </tr>
      </tbody>
    </table>
    </div>
    <div class="btns" style="margin-top:12px">
      <router-link class="btn primary" to="/scheduler">{{ t('nav.scheduler') }}</router-link>
      <router-link class="btn" to="/maintenance">{{ t('nav.maintenance') }}</router-link>
      <button @click="loadSysBundle">{{ t('common.refresh') }}</button>
    </div>
  </div>
</div>
</template>

<script setup>
import { inject } from 'vue'
import { injectI18n } from '../i18n'
import { asArray, asRecord, finiteN, finiteText, withUnit } from '../lib/finite'
import LoadFailure from './LoadFailure.vue'

const { t } = injectI18n()
const {
  loadSysBundle,
  sysBundle,
  sysBundleError,
} = inject('settingsTab')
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

@media (max-width: 640px) {
  .form-grid { grid-template-columns: 1fr; gap: 5px; }
  .form-grid label { margin-top: 5px; }
}
</style>
