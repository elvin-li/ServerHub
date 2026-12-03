<!--
  Settings -> power tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div class="two-col">
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.power') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('settings.power_hint') }}</p>
    <!-- Same empty-vs-failed distinction as the Date & Time tab: the
         colored line in the assertions card names the failure but offers
         no retry and is never announced. -->
    <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
    <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
    <div class="form-grid" v-if="sysBundle?.power">
      <label>{{ t('settings.sleep') }}</label>
      <div class="row" style="gap:8px">
        <input v-model.number="powerForm.sleep" type="number" min="0" max="180" style="width:80px" :aria-label="t('settings.sleep')" />
        <span class="meta">{{ t('settings.minutes') }} · 0={{ t('settings.never') }}</span>
        <button class="tiny" :disabled="saving" @click="applyPower('sleep')">{{ t('common.apply') }}</button>
      </div>
      <label>{{ t('settings.displaysleep') }}</label>
      <div class="row" style="gap:8px">
        <input v-model.number="powerForm.displaysleep" type="number" min="0" max="180" style="width:80px" :aria-label="t('settings.displaysleep')" />
        <span class="meta">{{ t('settings.minutes') }}</span>
        <button class="tiny" :disabled="saving" @click="applyPower('displaysleep')">{{ t('common.apply') }}</button>
      </div>
      <label>{{ t('settings.disksleep') }}</label>
      <div class="row" style="gap:8px">
        <input v-model.number="powerForm.disksleep" type="number" min="0" max="180" style="width:80px" :aria-label="t('settings.disksleep')" />
        <span class="meta">{{ t('settings.minutes') }}</span>
        <button class="tiny" :disabled="saving" @click="applyPower('disksleep')">{{ t('common.apply') }}</button>
      </div>
      <label>WoL</label>
      <div class="row" style="gap:8px">
        <select v-model.number="powerForm.womp" style="width:100px" aria-label="WoL">
          <option :value="1">{{ t('common.on') }}</option>
          <option :value="0">{{ t('common.off') }}</option>
        </select>
        <button class="tiny" :disabled="saving" @click="applyPower('womp')">{{ t('common.apply') }}</button>
      </div>
    </div>
    <p class="hint">{{ finiteText(sysBundle?.power?.hint) }}</p>
  </div>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('settings.ups') }}</h2>
    <div class="form-grid" v-if="sysBundle?.power?.ups">
      <label>{{ t('settings.power_source') }}</label>
      <div>
        <span class="badge" :class="sysBundle.power.ups.on_ac ? 'ok' : 'warn'">
          {{ asRecord(asRecord(asRecord(sysBundle).power).ups).source === 'ac' ? 'AC' : finiteText(asRecord(asRecord(asRecord(sysBundle).power).ups).source) }}
        </span>
      </div>
      <label>{{ t('settings.battery') }}</label>
      <div>
        <span v-if="finiteN(sysBundle.power.ups.battery_percent, null) != null">
          {{ withUnit(sysBundle.power.ups.battery_percent, '%') }}
          <span class="meta" v-if="sysBundle.power.ups.charging">· {{ t('settings.charging') }}</span>
        </span>
        <span v-else>—</span>
      </div>
    </div>
    <p class="hint">{{ finiteText(sysBundle?.power?.ups?.hint) }}</p>
    <h2 class="section-title">{{ t('settings.assertions') }}</h2>
    <div v-if="sysBundleError && !sysBundle" class="sub" style="color:var(--down-text)">{{ finiteText(sysBundleError) }}</div>
    <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
    <div v-else-if="asArray(sysBundle.power?.assertions).length" class="mono" style="font-size:11px;max-height:180px;overflow:auto">
      <div v-for="(a,i) in asArray(sysBundle.power.assertions)" :key="i" style="margin-bottom:6px">{{ finiteText(a) }}</div>
    </div>
    <div v-else class="sub">{{ t('settings.no_assertions') }}</div>
    <p v-if="hiddenAssertions" class="hint">
      {{ t('settings.assertions_truncated', {
        shown: asArray(sysBundle?.power?.assertions).length,
        total: finiteN(sysBundle?.power?.assertion_count),
      }) }}
    </p>
    <div class="btns" style="margin-top:10px">
      <button @click="loadSysBundle">{{ t('common.refresh') }}</button>
      <router-link class="btn" to="/maintenance">{{ t('nav.maintenance') }}</router-link>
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
  applyPower,
  hiddenAssertions,
  loadSysBundle,
  powerForm,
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
