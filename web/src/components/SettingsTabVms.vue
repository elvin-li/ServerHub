<!--
  Settings -> vms tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div class="two-col">
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.vm_manager') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.vm_hint') }}</p>
    <!-- Same empty-vs-failed distinction as the Date & Time tab: the
         colored line in the list card names the failure but offers no
         retry and is never announced. -->
    <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
    <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
    <div class="form-grid" v-if="sysBundle?.vms">
      <label>UTM</label>
      <div>
        <span class="badge" :class="sysBundle.vms.utm_available ? 'ok' : 'warn'">
          {{ asRecord(asRecord(sysBundle).vms).utm_available ? t('common.ok') : '—' }}
        </span>
      </div>
      <label>OrbStack</label>
      <div>
        <span class="badge" :class="sysBundle.vms.orb_available ? 'ok' : 'warn'">
          {{ asRecord(asRecord(sysBundle).vms).orb_available ? t('common.ok') : '—' }}
        </span>
      </div>
      <label>{{ t('settings.vm_total') }}</label>
      <div>{{ finiteN(sysBundle.vms.total, 0) }} · {{ t('common.running') }} {{ finiteN(sysBundle.vms.running, 0) }}</div>
    </div>
    <div class="btns" style="margin-top:12px">
      <router-link class="btn primary" to="/vms">{{ t('nav.vms') }}</router-link>
      <button @click="loadSysBundle">{{ t('common.refresh') }}</button>
    </div>
  </div>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.vm_list') }}</h2>
    <div v-if="sysBundleError && !sysBundle" class="sub" style="color:var(--down-text)">{{ finiteText(sysBundleError) }}</div>
    <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
    <div class="table-wrap" v-else-if="asArray(sysBundle.vms?.items).length">
    <table class="dense fit-m">
      <thead><tr><th>{{ t('common.name') }}</th><th>{{ t('common.status') }}</th><th>{{ t('settings.col_backend') }}</th></tr></thead>
      <tbody>
        <tr v-for="v in asArray(asRecord(asRecord(sysBundle).vms).items)" :key="finiteText(asRecord(v).id)">
          <td>{{ finiteText(asRecord(v).name) }}</td>
          <td><span class="badge">{{ finiteText(asRecord(v).state) }}</span></td>
          <td class="mono">{{ finiteText(asRecord(v).backend) }}</td>
        </tr>
      </tbody>
    </table>
    </div>
    <div v-else class="sub">{{ t('settings.vm_empty') }}</div>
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
