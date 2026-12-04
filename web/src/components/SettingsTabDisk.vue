<!--
  Settings -> disk tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div class="two-col">
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.disk') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.disk_hint') }}</p>
    <!-- Same empty-vs-failed distinction as the Date & Time tab: the
         colored line in the disk-power card names the failure but offers
         no retry and is never announced. -->
    <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
    <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
    <div class="form-grid" v-if="sysBundle?.disk">
      <label>disksleep</label>
      <div>{{ finiteN(sysBundle.disk.disksleep_minutes) }} {{ t('settings.minutes') }}</div>
      <label>{{ t('settings.disk_count') }}</label>
      <div>{{ finiteN(sysBundle.disk.disk_count, 0) }}</div>
    </div>
    <p class="hint">{{ finiteText(sysBundle?.disk?.hint) }}</p>
    <div class="btns" style="margin-top:10px">
      <router-link class="btn primary" to="/main">{{ t('nav.main') }}</router-link>
    </div>
  </div>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.disk_power') }}</h2>
    <div v-if="sysBundleError && !sysBundle" class="sub" style="color:var(--down-text)">{{ finiteText(sysBundleError) }}</div>
    <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
    <div class="table-wrap" v-else-if="asArray(sysBundle.disk?.power_disks).length">
    <table class="dense fit-m">
      <thead><tr><th>{{ t('settings.disk') }}</th><th>{{ t('common.status') }}</th><th>{{ t('common.size') }}</th></tr></thead>
      <tbody>
        <tr v-for="d in asArray(asRecord(asRecord(sysBundle).disk).power_disks)" :key="finiteText(asRecord(d).id)">
          <td>{{ finiteText(asRecord(d).name) }}</td>
          <td><span class="badge">{{ finiteText(asRecord(d).power_state) }}</span></td>
          <td class="mono">{{ sizeGb(asRecord(d).size_gb) }}</td>
        </tr>
      </tbody>
    </table>
    </div>
    <div v-else class="sub">{{ t('settings.disk_power_empty') }}</div>
  </div>
</div>
</template>

<script setup>
import { inject } from 'vue'
import { injectI18n } from '../i18n'
import { asArray, asRecord, finiteN, finiteText } from '../lib/finite'
import LoadFailure from './LoadFailure.vue'

const { t } = injectI18n()
const {
  loadSysBundle,
  sizeGb,
  sysBundle,
  sysBundleError,
} = inject('settingsTab')
</script>

