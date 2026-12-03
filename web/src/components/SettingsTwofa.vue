<!--
  Two-factor (TOTP) card of Settings -> panel tab: status, enrollment with QR, recovery codes,
  disable and the admin rescue. Self-contained; mounted as an async chunk when the panel tab first
  shows, which also keeps the QR library out of the Settings chunk until enrollment.
-->
<template>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('twofa.title') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('twofa.hint') }}</p>
    <!-- role=alert, like the identical block on Account.vue: without it a
         failed 2FA status load appears silently for AT users. -->
    <div v-if="twofaError" class="hint bad" role="alert">
      {{ finiteText(twofaError) }}
      <button class="tiny" type="button" :disabled="twofaBusy" @click="loadTwofa">{{ t('common.retry') }}</button>
    </div>
    <div v-else-if="!twofa" class="hint">{{ t('common.loading') }}</div>
    <template v-else>
      <div class="form-grid">
        <label>{{ t('common.status') }}</label>
        <div>
          <span class="badge" :class="twofa.enabled ? 'ok' : 'warn'">
            {{ twofa.enabled ? t('common.on') : t('common.off') }}
          </span>
          <span v-if="twofa.enabled" class="hint" style="margin-left:8px">
            {{ t('twofa.recovery_remaining', { n: finiteN(twofa.recovery_remaining) }) }}
          </span>
        </div>
      </div>

      <!-- Recovery codes: rendered exactly once, straight from the response
           that minted them. Navigating away discards them forever. -->
      <div v-if="recoveryCodes.length" class="twofa-recovery">
        <strong>{{ t('twofa.recovery_title') }}</strong>
        <p class="hint" style="margin-top:4px">{{ t('twofa.recovery_hint') }}</p>
        <div class="twofa-recovery-grid">
          <code v-for="code in recoveryCodes" :key="finiteText(code)" class="mono">{{ finiteText(code) }}</code>
        </div>
        <div class="btns" style="margin-top:10px">
          <button @click="copyRecoveryCodes">{{ copiedRecovery ? t('common.copied') : t('twofa.recovery_copy') }}</button>
          <button class="primary" @click="recoveryCodes = []">{{ t('twofa.recovery_done') }}</button>
        </div>
      </div>

      <template v-if="!twofa.enabled">
        <div v-if="!twofaEnroll" class="btns" style="margin-top:10px">
          <button class="primary" :disabled="twofaBusy" @click="startTwofaEnroll">{{ t('twofa.enable') }}</button>
        </div>
        <div v-else>
          <p class="hint">{{ t('twofa.enroll_hint') }}</p>
          <!-- aria-hidden: the QR encodes the same secret shown in the
               "Manual entry secret" below, so for a screen reader it is a
               duplicate with no name, announced as an anonymous graphic
               (same as the Account and WireGuard QRs). -->
          <div class="twofa-qr" aria-hidden="true" v-html="twofaEnroll.qrSvg"></div>
          <div class="form-grid" style="margin-top:8px">
            <label>{{ t('twofa.manual_secret') }}</label>
            <code class="mono" style="user-select:all;word-break:break-all">{{ finiteText(twofaEnroll.manual_entry) }}</code>
            <label>{{ t('twofa.code_label') }}</label>
            <input v-model.trim="twofaCode" inputmode="numeric" autocomplete="one-time-code" maxlength="10" :aria-label="t('twofa.code_label')" />
          </div>
          <div class="btns" style="margin-top:10px">
            <button class="primary" :disabled="twofaBusy || !twofaCode" @click="confirmTwofaEnroll">{{ t('twofa.confirm') }}</button>
            <button :disabled="twofaBusy" @click="cancelTwofaEnroll">{{ t('common.cancel') }}</button>
          </div>
        </div>
      </template>
      <template v-else>
        <p class="hint">{{ t('twofa.enabled_hint') }}</p>
        <div class="form-grid">
          <label>{{ t('twofa.code_for_action') }}</label>
          <input v-model.trim="twofaActionCode" autocomplete="one-time-code" maxlength="16" :aria-label="t('twofa.code_for_action')" />
        </div>
        <div class="btns" style="margin-top:10px">
          <button :disabled="twofaBusy || !twofaActionCode" @click="regenTwofaRecovery">{{ t('twofa.regen') }}</button>
          <button class="danger" :disabled="twofaBusy || !twofaActionCode" @click="disableTwofa">{{ t('twofa.disable') }}</button>
        </div>
      </template>

      <h2 class="section-title">{{ t('twofa.admin_reset') }}</h2>
      <p class="hint" style="margin-top:0">{{ t('twofa.admin_reset_hint') }}</p>
      <div class="form-grid">
        <label>{{ t('settings.username') }}</label>
        <!-- The old aria-label repeated the section heading ("Rescue
             another account"), so a speech-input user saying the visible
             "Username" label could not reach the field. The name keeps the
             rescue context so the form-controls listing can still tell it
             apart from the password card's username input. -->
        <input v-model.trim="twofaResetUser" maxlength="64" :aria-label="t('twofa.admin_reset_user')" />
      </div>
      <div class="btns" style="margin-top:10px">
        <button class="danger" :disabled="twofaBusy || !twofaResetUser" @click="adminResetTwofa">{{ t('twofa.admin_reset_button') }}</button>
      </div>
    </template>
  </div>
</template>

<script setup>
import { inject, onMounted, onUnmounted, ref } from 'vue'
import {
  adminDisableTotp,
  confirmTotp,
  disableTotp,
  enrollTotp,
  getTotpStatus,
  regenerateTotpRecovery,
} from '../api/client'
import { injectI18n } from '../i18n'
import { finiteN, finiteText } from '../lib/finite'
import { copyToClipboard } from '../lib/clipboard'
import { qrSvg } from '../lib/qrSvg'
import { useRetained, useSettingsAlive } from '../composables/useRetained'

const toast = inject('toast')
const { t } = injectI18n()

let pageAlive = true
// A write's reply lands while Settings is open, even after a switch to another tab
// unmounted this card: its data is retained, and a one-time secret or a save result
// must not be lost (they were not when this card lived in Settings.vue).
const writeAlive = useSettingsAlive(() => pageAlive)
// Each loader sequences its own reads; leaving the page invalidates the one in flight.
const readGenerations = Object.create(null)
function beginRead(key) {
  readGenerations[key] = (readGenerations[key] || 0) + 1
  return readGenerations[key]
}
function readCurrent(key, generation) {
  return pageAlive && readGenerations[key] === generation
}

// Data the card keeps while its tab is not showing (see useRetained).
const {
  twofa,
  twofaError,
  twofaEnroll,
  twofaCode,
  twofaActionCode,
  twofaResetUser,
  recoveryCodes,
  copiedRecovery,
} = useRetained('SettingsTwofa', () => ({
  twofa: ref(null),          // status from the server, null while unknown
  twofaError: ref(''),
  twofaEnroll: ref(null),    // {secret, otpauth_uri, manual_entry, qrSvg}
  twofaCode: ref(''),        // pairing confirmation input
  twofaActionCode: ref(''),  // disable / regenerate input
  twofaResetUser: ref(''),   // admin rescue target
  recoveryCodes: ref([]),    // plaintext codes, shown exactly once
  copiedRecovery: ref(false),
}))

const twofaBusy = ref(false)

let copyRecoveryTimer = 0

let twofaBusyGeneration = 0

function beginTwofaBusy() {
  const generation = ++twofaBusyGeneration
  twofaBusy.value = true
  return generation
}

function endTwofaBusy(generation) {
  if (generation === twofaBusyGeneration && pageAlive) twofaBusy.value = false
}

async function loadTwofa() {
  const generation = beginRead('twofa')
  try {
    const next = await getTotpStatus()
    if (!readCurrent('twofa', generation)) return
    twofa.value = next
    twofaError.value = ''
  } catch (e) {
    if (!readCurrent('twofa', generation)) return
    twofa.value = null
    twofaError.value = finiteText(e.message || String(e), '')
  }
}

/** Same rendering path as the WireGuard peer QR: qrcode-generator builds the
 *  SVG from encoded modules only (never interpolating the payload as markup),
 *  and the wrapper constrains it so the whole symbol stays visible. */
async function totpQrSvg(text) {
  try {
    return await qrSvg(text)
  } catch {
    return ''
  }
}

async function startTwofaEnroll() {
  const generation = beginTwofaBusy()
  try {
    const r = await enrollTotp()
    if (!writeAlive()) return
    const qr = await totpQrSvg(r.otpauth_uri)
    if (!writeAlive()) return
    twofaEnroll.value = { ...r, qrSvg: qr }
    twofaCode.value = ''
  } catch (e) {
    if (!writeAlive()) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endTwofaBusy(generation)
  }
}

function cancelTwofaEnroll() {
  twofaEnroll.value = null
  twofaCode.value = ''
}

async function confirmTwofaEnroll() {
  const generation = beginTwofaBusy()
  try {
    const r = await confirmTotp(twofaCode.value)
    if (!writeAlive()) return
    recoveryCodes.value = r.recovery_codes || []
    copiedRecovery.value = false
    twofaEnroll.value = null
    twofaCode.value = ''
    toast('✅ ' + t('twofa.enabled_toast'))
    await loadTwofa()
  } catch (e) {
    if (!writeAlive()) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endTwofaBusy(generation)
  }
}

async function disableTwofa() {
  if (!confirm(t('twofa.disable_confirm'))) return
  const generation = beginTwofaBusy()
  try {
    await disableTotp(twofaActionCode.value)
    if (!writeAlive()) return
    twofaActionCode.value = ''
    recoveryCodes.value = []
    toast('✅ ' + t('twofa.disabled_toast'))
    await loadTwofa()
  } catch (e) {
    if (!writeAlive()) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endTwofaBusy(generation)
  }
}

async function regenTwofaRecovery() {
  if (!confirm(t('twofa.regen_confirm'))) return
  const generation = beginTwofaBusy()
  try {
    const r = await regenerateTotpRecovery(twofaActionCode.value)
    if (!writeAlive()) return
    recoveryCodes.value = r.recovery_codes || []
    copiedRecovery.value = false
    twofaActionCode.value = ''
    await loadTwofa()
  } catch (e) {
    if (!writeAlive()) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endTwofaBusy(generation)
  }
}

async function adminResetTwofa() {
  if (!confirm(t('twofa.admin_reset_confirm', { name: finiteText(twofaResetUser.value) }))) return
  const generation = beginTwofaBusy()
  try {
    await adminDisableTotp(twofaResetUser.value)
    if (!writeAlive()) return
    toast('✅ ' + t('twofa.admin_reset_toast', { name: finiteText(twofaResetUser.value) }))
    twofaResetUser.value = ''
    await loadTwofa()
  } catch (e) {
    if (!writeAlive()) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endTwofaBusy(generation)
  }
}

async function copyRecoveryCodes() {
  const ok = await copyToClipboard(recoveryCodes.value.join('\n'))
  if (!pageAlive) return
  if (!ok) {
    toast('❌ ' + t('common.copy_failed'))
    return
  }
  copiedRecovery.value = true
  clearTimeout(copyRecoveryTimer)
  copyRecoveryTimer = setTimeout(() => {
    if (!pageAlive) return
    copiedRecovery.value = false
  }, 2000)
}

// ── API keys ─────────────────────────────────────────────────────────────────

onMounted(() => {
  pageAlive = true
  loadTwofa()
})
onUnmounted(() => {
  pageAlive = false
  twofaBusyGeneration += 1
  clearTimeout(copyRecoveryTimer)
})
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

/* Same constraint story as WireGuard's .wg-qr: the scalable SVG has no
   intrinsic size, so the wrapper fixes one and keeps a light quiet zone. */

.twofa-qr {
  width: 190px; max-width: 100%; aspect-ratio: 1; margin: 10px 0;
  padding: 8px; background: #fff; border-radius: 8px; border: 1px solid var(--line);
}

.twofa-qr :deep(svg) { display: block; width: 100%; height: 100%; }

.twofa-recovery, .apikey-created {
  margin: 12px 0; padding: 12px; border-radius: 8px;
  background: color-mix(in srgb, var(--ok) 8%, var(--bg));
  border: 1px solid color-mix(in srgb, var(--ok) 25%, transparent);
}

.twofa-recovery-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(120px, 1fr));
  gap: 6px; margin-top: 8px;
}

.twofa-recovery-grid code { padding: 4px 8px; background: var(--card); border-radius: 5px; border: 1px solid var(--line); user-select: all; }

@media (max-width: 640px) {
  .form-grid { grid-template-columns: 1fr; gap: 5px; }
  .form-grid label { margin-top: 5px; }
}
</style>
