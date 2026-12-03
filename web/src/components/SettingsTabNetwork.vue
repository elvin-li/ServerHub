<!--
  Settings -> network tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div class="two-col">
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.network') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.network_hint') }}</p>
    <!-- Same empty-vs-failed distinction as the Date & Time tab. -->
    <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
    <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
    <div class="form-grid" v-if="sysBundle?.alias_auto">
      <label>{{ t('settings.auto_bind') }}</label>
      <div>
        <span class="badge" :class="sysBundle.alias_auto.config?.auto_bind ? 'ok' : 'warn'">
          {{ asRecord(asRecord(asRecord(sysBundle).alias_auto).config).auto_bind ? t('common.on') : t('common.off') }}
        </span>
      </div>
      <label>{{ t('settings.preferred_nic') }}</label>
      <div class="mono" v-if="sysBundle.alias_auto.preferred">
        {{ finiteText(sysBundle.alias_auto.preferred.device) }} · {{ finiteText(sysBundle.alias_auto.preferred.service) }}
        · {{ finiteText(sysBundle.alias_auto.preferred.primary_ip) }}
      </div>
      <div v-else style="color:var(--down-text)">—</div>
      <label>{{ t('settings.managed_ips') }}</label>
      <div>
        <span v-for="ip in asArray(sysBundle.alias_auto.config?.ips)" :key="ip" class="badge ok" style="margin-right:4px">{{ finiteText(ip) }}</span>
      </div>
    </div>
    <div class="btns" style="margin-top:12px">
      <router-link class="btn primary" to="/network">{{ t('nav.network') }}</router-link>
      <button @click="runAliasAlign" :disabled="saving">{{ t('settings.align_alias') }}</button>
      <button @click="loadSysBundle">{{ t('common.refresh') }}</button>
    </div>
  </div>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.shortcuts') }}</h2>
    <div class="btns" style="flex-direction:column;align-items:stretch">
      <router-link class="btn" to="/network">{{ t('nav.network') }}</router-link>
      <router-link class="btn" to="/gateway">{{ t('nav.gateway') }}</router-link>
      <router-link class="btn" to="/wireguard">{{ t('nav.wireguard') }}</router-link>
      <router-link class="btn" to="/bookmarks">{{ t('nav.bookmarks') }}</router-link>
    </div>
  </div>
</div>
</template>

<script setup>
import { inject } from 'vue'
import { injectI18n } from '../i18n'
import { asArray, asRecord, finiteText } from '../lib/finite'
import LoadFailure from './LoadFailure.vue'

const { t } = injectI18n()
const {
  loadSysBundle,
  runAliasAlign,
  saving,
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
