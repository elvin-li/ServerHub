<!--
  Settings -> shares tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div class="two-col">
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.shares') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.shares_hint') }}</p>
    <!-- Same empty-vs-failed distinction as the Date & Time tab. -->
    <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
    <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
    <div class="form-grid" v-if="sysBundle?.shares">
      <label>smbd</label>
      <div>
        <span class="badge" :class="sysBundle.shares.smb_running ? 'ok' : 'down'">
          {{ asRecord(asRecord(sysBundle).shares).smb_running ? t('common.running') : t('common.off') }}
        </span>
      </div>
      <label>{{ t('settings.share_count') }}</label>
      <div>{{ finiteN(sysBundle.shares.share_count, 0) }}</div>
    </div>
    <p class="hint">{{ finiteText(sysBundle?.shares?.hint) }}</p>
    <div class="btns" style="margin-top:10px">
      <router-link class="btn primary" to="/shares">{{ t('nav.shares') }}</router-link>
      <router-link class="btn" to="/users">{{ t('nav.users') }}</router-link>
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

