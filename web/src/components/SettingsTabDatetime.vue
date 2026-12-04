<!--
  Settings -> datetime tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div class="two-col">
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.datetime') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.datetime_hint') }}</p>
    <!-- The read-only system tabs render nothing but their headings while
         the bundle is missing, so a failed read looked like an empty page
         with no explanation and no way to retry. -->
    <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
    <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
    <div class="form-grid" v-if="sysBundle?.datetime">
      <label>{{ t('settings.now') }}</label>
      <div class="mono">{{ finiteText(sysBundle.datetime.now) }}</div>
      <label>{{ t('settings.timezone') }}</label>
      <div class="mono">{{ finiteText(sysBundle.datetime.timezone) }}</div>
      <label>NTP</label>
      <div>
        <span class="badge" :class="sysBundle.datetime.ntp_enabled ? 'ok' : 'warn'">
          {{ asRecord(asRecord(sysBundle).datetime).ntp_enabled == null ? '—' : (asRecord(asRecord(sysBundle).datetime).ntp_enabled ? t('common.on') : t('common.off')) }}
        </span>
        <span class="mono" style="margin-left:8px">{{ finiteText(sysBundle.datetime.ntp_server, '') }}</span>
      </div>
      <label>Unix</label>
      <div class="mono">{{ finiteN(sysBundle.datetime.unix) }}</div>
    </div>
    <p class="hint">{{ finiteText(sysBundle?.datetime?.hint) }}</p>
    <div class="btns" style="margin-top:10px">
      <button class="primary" @click="loadSysBundle">{{ t('common.refresh') }}</button>
    </div>
  </div>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.shortcuts') }}</h2>
    <div class="btns" style="flex-direction:column;align-items:stretch">
      <router-link class="btn" to="/scheduler">{{ t('nav.scheduler') }}</router-link>
      <router-link class="btn" to="/maintenance">{{ t('nav.maintenance') }}</router-link>
    </div>
  </div>
</div>
</template>

<script setup>
import { inject } from 'vue'
import { injectI18n } from '../i18n'
import { asRecord, finiteN, finiteText } from '../lib/finite'
import LoadFailure from './LoadFailure.vue'

const { t } = injectI18n()
const {
  loadSysBundle,
  sysBundle,
  sysBundleError,
} = inject('settingsTab')
</script>

