<!--
  Settings -> identity tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div class="two-col">
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.identity') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.identity_hint') }}</p>
    <div class="form-grid">
      <label>{{ t('settings.computer_name') }}</label>
      <input v-model="identityForm.computer_name" type="text" placeholder="ComputerName" :aria-label="t('settings.computer_name')" />
      <label>{{ t('settings.hostname') }}</label>
      <div class="mono">{{ finiteText(identity?.hostname) }}</div>
      <label>LocalHostName</label>
      <div class="mono">{{ finiteText(identity?.local_hostname) }}</div>
      <label>{{ t('settings.model') }}</label>
      <div class="mono" style="font-size:12px">{{ finiteText(identity?.model) }}</div>
      <label>{{ t('settings.timezone') }}</label>
      <div class="mono">{{ finiteText(identity?.timezone) }}</div>
      <label>{{ t('settings.platform') }}</label>
      <div class="mono" style="font-size:11px">{{ finiteText(identity?.platform) }}</div>
      <label>{{ t('settings.host_ip') }}</label>
      <input v-model="identityForm.host_ip" type="text" placeholder="auto" :aria-label="t('settings.host_ip')" />
      <label>{{ t('settings.probe_current') }}</label>
      <div class="mono">{{ finiteText(identity?.host_ip) }}</div>
      <label>{{ t('settings.comment') }}</label>
      <input v-model="identityForm.comment" type="text" :aria-label="t('settings.comment')" />
    </div>
    <!-- The fields above are blank until loadIdentity() succeeds, and Save
         sends them unconditionally, so a failed load must disable Save
         rather than let it write empty strings over the stored values. -->
    <div
      v-if="identityError"
      class="tile"
      style="margin-top:10px;border-left:3px solid var(--down)"
      role="alert"
    >
      <div>{{ t('settings.identity_load_failed') }}</div>
      <div class="sub mono" style="margin-top:4px">{{ finiteText(identityError) }}</div>
    </div>
    <div class="btns" style="margin-top:12px">
      <button class="primary" :disabled="saving || !identityLoaded" @click="saveIdentity">{{ t('settings.save_identity') }}</button>
      <button :disabled="saving" @click="loadIdentity">{{ t('common.reload') }}</button>
    </div>
  </div>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.shortcuts') }}</h2>
    <div class="btns" style="flex-direction:column;align-items:stretch">
      <router-link class="btn" to="/users">{{ t('nav.users') }}</router-link>
      <router-link class="btn" to="/scheduler">{{ t('nav.scheduler') }}</router-link>
      <router-link class="btn" to="/health">{{ t('nav.health') }}</router-link>
      <router-link class="btn" to="/gateway">{{ t('nav.gateway') }}</router-link>
      <router-link class="btn" to="/containers">{{ t('nav.docker') }}</router-link>
    </div>
  </div>
</div>
</template>

<script setup>
import { inject } from 'vue'
import { injectI18n } from '../i18n'
import { finiteText } from '../lib/finite'

const { t } = injectI18n()
const {
  identity,
  identityError,
  identityForm,
  identityLoaded,
  loadIdentity,
  saveIdentity,
  saving,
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
