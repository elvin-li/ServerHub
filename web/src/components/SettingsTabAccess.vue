<!--
  Settings -> access tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div class="two-col">
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.access') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.access_hint') }}</p>
    <!-- Same empty-vs-failed distinction as the Date & Time tab. -->
    <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
    <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
    <div class="form-grid" v-if="sysBundle?.management">
      <label>{{ t('settings.panel_port') }}</label>
      <div class="mono">{{ finiteN(sysBundle.management.panel_port) }}</div>
      <label>{{ t('settings.auth') }}</label>
      <div>
        <span class="badge" :class="sysBundle.management.auth_enabled ? 'ok' : 'warn'">
          {{ asRecord(asRecord(sysBundle).management).auth_enabled ? t('common.on') : t('common.off') }}
        </span>
        · {{ finiteText(sysBundle.management.username) }}
      </div>
      <label>{{ t('settings.auth_localhost') }}</label>
      <div>{{ asRecord(asRecord(sysBundle).management).allow_localhost ? t('common.yes') : t('common.no') }}</div>
      <label>{{ t('tools.host_ip') }}</label>
      <div class="mono">{{ finiteText(sysBundle.management.host_ip) }}</div>
      <label>Nginx HTTPS</label>
      <div class="mono">{{ finiteText(sysBundle.management.nginx_https) }}</div>
      <label>{{ t('settings.version') }}</label>
      <div>
        ServerHub {{ finiteText(sysBundle.management.version) }}
        <template v-if="sysBundle.management.panel_update?.update_available">
          · {{ t('settings.update_available', { v: finiteText(sysBundle.management.panel_update.latest) }) }}
          <router-link class="btn tiny primary" to="/tools?tab=updates">{{ t('dashboard.open_updates') }}</router-link>
        </template>
      </div>
    </div>
    <div class="btns" style="margin-top:12px">
      <button class="primary" @click="switchTab('panel')">{{ t('settings.edit_panel') }}</button>
      <a class="btn" href="/api/export/services-yaml" download="services.yaml">{{ t('settings.export_yaml') }}</a>
    </div>
  </div>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.paths') }}</h2>
    <div class="mono" style="font-size:11px;line-height:1.6" v-if="sysBundle?.management?.paths">
      <div>BASE: {{ finiteText(sysBundle.management.paths.base) }}</div>
      <div>YAML: {{ finiteText(sysBundle.management.paths.services_yaml) }}</div>
      <div v-if="sysBundle.management.paths.data">DATA: {{ finiteText(sysBundle.management.paths.data) }}</div>
    </div>
    <div class="btns" style="margin-top:12px;flex-direction:column;align-items:stretch">
      <router-link class="btn" to="/modules">{{ t('nav.modules') }}</router-link>
      <router-link class="btn" to="/health">{{ t('nav.health') }}</router-link>
      <router-link class="btn" to="/backups">{{ t('nav.backups') }}</router-link>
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
  switchTab,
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
