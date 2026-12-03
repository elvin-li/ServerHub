<!--
  Settings -> advanced tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div>
<div class="two-col">
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.advanced') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.advanced_hint') }}</p>
    <div class="form-grid">
      <!-- Same as the notify tab: the grid <label>s carry no for/id, so
           each checkbox names itself. -->
      <label>{{ t('settings.adaptive') }}</label>
      <input type="checkbox" v-model="form.adaptive" :aria-label="t('settings.adaptive')" />
      <label>{{ t('settings.alias_auto') }}</label>
      <input type="checkbox" v-model="form.ip_aliases.auto_bind" :aria-label="t('settings.alias_auto')" />
      <label>{{ t('settings.prefer_wired') }}</label>
      <input type="checkbox" v-model="form.ip_aliases.prefer_wired" :aria-label="t('settings.prefer_wired')" />
      <label>{{ t('settings.alias_interval') }}</label>
      <!-- Backend is IpAliasesPatch.interval = Field(ge=30, le=600); a lower
           bound of 15 here made the whole Advanced save 422 silently. -->
      <input v-model.number="form.ip_aliases.interval" type="number" min="30" max="600" :aria-label="t('settings.alias_interval')" />
      <label>{{ t('settings.resource_mode') }}</label>
      <select v-model="form.resource_mode" :aria-label="t('settings.resource_mode')">
        <option value="low">{{ t('settings.resource_mode_low') }}</option>
        <option value="high">{{ t('settings.resource_mode_high') }}</option>
      </select>
      <label>{{ t('settings.metrics_interval') }}</label>
      <input v-model.number="form.metrics_interval" type="number" min="15" max="600" :aria-label="t('settings.metrics_interval')" />
      <label>{{ t('settings.alert_interval') }}</label>
      <input v-model.number="form.alert_interval" type="number" min="15" max="600" :aria-label="t('settings.alert_interval')" />
    </div>
    <p class="hint">{{ t('settings.resource_mode_hint') }}</p>
    <p class="hint">{{ t('settings.adaptive_hint') }}</p>
    <div class="btns" style="margin-top:12px">
      <button class="primary" :disabled="saving" @click="saveAdvanced">{{ t('settings.save_settings') }}</button>
    </div>
  </div>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.terminal_title') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.terminal_hint') }}</p>
    <div class="form-grid">
      <label>{{ t('settings.terminal_host_enabled') }}</label>
      <input type="checkbox" v-model="form.terminal.host_enabled" :aria-label="t('settings.terminal_host_enabled')" />
    </div>
    <p class="hint danger-hint">⚠ {{ t('settings.terminal_warning') }}</p>
    <div class="btns" style="margin-top:12px">
      <button class="primary" :disabled="saving" @click="saveTerminal">{{ t('settings.save_settings') }}</button>
    </div>
  </div>
  <div class="card" data-test="settings-ollama">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.ollama_title') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.ollama_hint') }}</p>
    <div class="form-grid">
      <label>{{ t('settings.ollama_url') }}</label>
      <input v-model="form.ollama.url" type="text" :aria-label="t('settings.ollama_url')" />
      <label>{{ t('settings.ollama_label') }}</label>
      <input
        v-model="form.ollama.label"
        type="text"
        :placeholder="t('settings.ollama_label_ph')"
        :aria-label="t('settings.ollama_label')"
      />
    </div>
    <div class="btns" style="margin-top:12px">
      <button class="primary" :disabled="saving" @click="saveOllama">{{ t('settings.save_settings') }}</button>
      <router-link class="btn" to="/ollama">{{ t('nav.ollama') }}</router-link>
    </div>
  </div>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.ssd_friendly') }}</h2>
    <p class="hint" style="margin-top:0">{{ finiteText(sysBundle?.other?.ssd_friendly?.hint, '') || t('settings.ssd_hint') }}</p>
    <ul class="hint" style="margin:0;padding-left:18px;line-height:1.7">
      <li>{{ t('settings.ssd_item_metrics') }}</li>
      <li>{{ t('settings.ssd_item_alerts') }}</li>
      <li>{{ t('settings.ssd_item_bak') }}</li>
      <li>{{ t('settings.ssd_item_interval') }}</li>
    </ul>
  </div>
</div>
<ServiceSignatures />
<GroupRules />
</div>
</template>

<script setup>
import { defineAsyncComponent, inject } from 'vue'
import { injectI18n } from '../i18n'
import { finiteText } from '../lib/finite'

const { t } = injectI18n()
const {
  form,
  saveAdvanced,
  saveOllama,
  saveTerminal,
  saving,
  sysBundle,
} = inject('settingsTab')

// Each is the whole body of one section of this tab.
const ServiceSignatures = defineAsyncComponent(() => import('./ServiceSignatures.vue'))
const GroupRules = defineAsyncComponent(() => import('./GroupRules.vue'))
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
