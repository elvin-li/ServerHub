<!--
  Settings -> diagnostics tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div class="two-col">
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.diagnostics') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.diagnostics_hint') }}</p>
    <div class="btns" style="flex-direction:column;align-items:stretch">
      <button class="primary" :disabled="saving" @click="runDiagnostics">{{ t('settings.gen_diagnostics') }}</button>
      <a class="btn" href="/api/diagnostics/download">{{ t('settings.download_diagnostics') }}</a>
      <a class="btn" href="/api/export/services-yaml" download="services.yaml">{{ t('settings.export_yaml') }}</a>
      <router-link class="btn" to="/health">{{ t('nav.health') }}</router-link>
      <router-link class="btn" to="/logs">{{ t('nav.logs') }}</router-link>
    </div>
    <!-- role=status: the saved path (or the save failure) lands here after
         the click; without a live region it appeared silently. -->
    <p class="hint" v-if="diagMsg" style="margin-top:12px" role="status">{{ finiteText(diagMsg) }}</p>
  </div>
  <div class="card" v-if="diagPreview">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.diag_preview') }}</h2>
    <pre class="mono" style="font-size:11px;max-height:360px;overflow:auto;margin:0;white-space:pre-wrap" role="status" aria-live="polite">{{ finiteText(diagPreview) }}</pre>
  </div>
</div>
</template>

<script setup>
import { inject } from 'vue'
import { injectI18n } from '../i18n'
import { finiteText } from '../lib/finite'

const { t } = injectI18n()
const {
  diagMsg,
  diagPreview,
  runDiagnostics,
  saving,
} = inject('settingsTab')
</script>

<style scoped>
.hint { margin-top: 12px; color: var(--sub); font-size: 12px; line-height: 1.55; }
</style>
