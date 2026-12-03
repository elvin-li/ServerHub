<!--
  API keys card of Settings -> panel tab: list, create (plaintext shown once), copy, revoke.
  Self-contained; mounted as an async chunk when the panel tab first shows.
-->
<template>
  <div class="card">
    <h2 class="section-title" style="margin-top:0">{{ t('apikeys.title') }}</h2>
    <p class="hint" style="margin-top:0">{{ t('apikeys.hint') }}</p>

    <!-- The plaintext key exists only in this response; it is shown once
         with a copy button and never listed again. -->
    <div v-if="createdKey" class="apikey-created">
      <strong>{{ t('apikeys.created_title') }}</strong>
      <p class="hint" style="margin-top:4px">{{ t('apikeys.created_hint') }}</p>
      <div class="apikey-value-row">
        <code class="mono" style="user-select:all;word-break:break-all">{{ finiteText(createdKey.key) }}</code>
        <button @click="copyCreatedKey">{{ copiedKey ? t('common.copied') : t('common.copy') }}</button>
      </div>
      <div class="btns" style="margin-top:10px">
        <button class="primary" @click="createdKey = null">{{ t('common.close') }}</button>
      </div>
    </div>

    <div class="table-wrap" v-if="(apiKeys || []).length" style="margin-bottom:12px">
    <table class="dense fit-m">
      <thead>
        <tr>
          <th>{{ t('common.name') }}</th>
          <th>{{ t('apikeys.role') }}</th>
          <th class="col-hide-m">{{ t('apikeys.created') }}</th>
          <th class="col-hide-m">{{ t('apikeys.last_used') }}</th>
          <th class="col-hide-m">{{ t('apikeys.expires') }}</th>
          <th class="ops"><span class="sr-only">{{ t('common.actions') }}</span></th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="key in apiKeys" :key="key.id">
          <td>
            {{ finiteText(key.name) }}
            <div class="show-m sub">{{ fmtEpoch(key.created) }} · {{ key.last_used ? fmtEpoch(key.last_used) : t('apikeys.never_used') }}</div>
            <div class="show-m sub">{{ key.expires ? fmtEpoch(key.expires) : t('apikeys.no_expiry') }}</div>
          </td>
          <td><span class="badge" :class="key.role === 'admin' ? 'warn' : 'ok'">{{ key.role === 'admin' ? t('apikeys.role_admin') : t('apikeys.role_member') }}</span></td>
          <td class="mono col-hide-m">{{ fmtEpoch(key.created) }}</td>
          <td class="mono col-hide-m">{{ key.last_used ? fmtEpoch(key.last_used) : t('apikeys.never_used') }}</td>
          <td class="mono col-hide-m">{{ key.expires ? fmtEpoch(key.expires) : t('apikeys.no_expiry') }}</td>
          <td class="ops">
            <button class="danger" :disabled="apiKeyBusy" @click="revokeKey(key)">{{ t('apikeys.revoke') }}</button>
          </td>
        </tr>
      </tbody>
    </table>
    </div>
    <p v-else-if="apiKeysError" class="hint" style="color:var(--down-text)" role="alert">{{ finiteText(apiKeysError) }}</p>
    <p v-else-if="apiKeys" class="hint">{{ t('apikeys.empty') }}</p>
    <p v-else class="hint">{{ t('common.loading') }}</p>

    <div class="form-grid">
      <label>{{ t('common.name') }}</label>
      <input v-model.trim="newKey.name" maxlength="64" :placeholder="t('apikeys.name_ph')" :aria-label="t('common.name')" />
      <label>{{ t('apikeys.role') }}</label>
      <select v-model="newKey.role" :aria-label="t('apikeys.role')">
        <option value="member">{{ t('apikeys.role_member') }}</option>
        <option value="admin">{{ t('apikeys.role_admin') }}</option>
      </select>
      <label>{{ t('apikeys.expires_days') }}</label>
      <input v-model.number="newKey.expiresDays" type="number" min="1" max="3650" :placeholder="t('apikeys.no_expiry')" :aria-label="t('apikeys.expires_days')" />
    </div>
    <p class="hint" v-if="newKey.role === 'admin'">{{ t('apikeys.admin_warning') }}</p>
    <div class="btns" style="margin-top:10px">
      <button class="primary" :disabled="apiKeyBusy || !newKey.name" @click="createKey">{{ t('apikeys.create') }}</button>
    </div>
  </div>
</template>

<script setup>
import { inject, onMounted, onUnmounted, ref } from 'vue'
import {
  createApiKey,
  listApiKeys,
  revokeApiKey,
} from '../api/client'
import { injectI18n } from '../i18n'
import { finiteText, fmtTs } from '../lib/finite'
import { copyToClipboard } from '../lib/clipboard'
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
  apiKeys,
  apiKeysError,
  newKey,
  createdKey,
  copiedKey,
} = useRetained('SettingsApiKeys', () => ({
  apiKeys: ref(null),        // list from the server, null while unknown
  apiKeysError: ref(''),
  newKey: ref({ name: '', role: 'member', expiresDays: null }),
  createdKey: ref(null),     // {key, record}: plaintext lives only here
  copiedKey: ref(false),
}))

const apiKeyBusy = ref(false)

let copyKeyTimer = 0

let apiKeyBusyGeneration = 0

function beginApiKeyBusy() {
  const generation = ++apiKeyBusyGeneration
  apiKeyBusy.value = true
  return generation
}

function endApiKeyBusy(generation) {
  if (generation === apiKeyBusyGeneration && pageAlive) apiKeyBusy.value = false
}

async function loadApiKeys() {
  const generation = beginRead('apiKeys')
  try {
    const next = await listApiKeys()
    if (!readCurrent('apiKeys', generation)) return
    apiKeys.value = next.keys || []
    apiKeysError.value = ''
  } catch (e) {
    if (!readCurrent('apiKeys', generation)) return
    apiKeysError.value = finiteText(e.message || String(e), '')
  }
}

function fmtEpoch(value) {
  return fmtTs(value)
}

async function createKey() {
  const generation = beginApiKeyBusy()
  try {
    const r = await createApiKey({
      name: newKey.value.name,
      role: newKey.value.role,
      expiresDays: newKey.value.expiresDays || null,
    })
    if (!writeAlive()) return
    createdKey.value = r
    copiedKey.value = false
    newKey.value = { name: '', role: 'member', expiresDays: null }
    await loadApiKeys()
  } catch (e) {
    if (!writeAlive()) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endApiKeyBusy(generation)
  }
}

async function copyCreatedKey() {
  const ok = await copyToClipboard(createdKey.value?.key)
  if (!pageAlive) return
  if (!ok) {
    toast('❌ ' + t('common.copy_failed'))
    return
  }
  copiedKey.value = true
  clearTimeout(copyKeyTimer)
  copyKeyTimer = setTimeout(() => {
    if (!pageAlive) return
    copiedKey.value = false
  }, 2000)
}

async function revokeKey(key) {
  if (!confirm(t('apikeys.revoke_confirm', { name: finiteText(key.name) }))) return
  const generation = beginApiKeyBusy()
  try {
    await revokeApiKey(key.id)
    if (!writeAlive()) return
    toast('✅ ' + t('apikeys.revoked_toast', { name: finiteText(key.name) }))
    await loadApiKeys()
  } catch (e) {
    if (!writeAlive()) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endApiKeyBusy(generation)
  }
}

onMounted(() => {
  pageAlive = true
  loadApiKeys()
})
onUnmounted(() => {
  pageAlive = false
  apiKeyBusyGeneration += 1
  clearTimeout(copyKeyTimer)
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

.twofa-recovery, .apikey-created {
  margin: 12px 0; padding: 12px; border-radius: 8px;
  background: color-mix(in srgb, var(--ok) 8%, var(--bg));
  border: 1px solid color-mix(in srgb, var(--ok) 25%, transparent);
}

.apikey-value-row { display: flex; align-items: center; gap: 8px; margin-top: 8px; }

.apikey-value-row code { flex: 1; min-width: 0; padding: 6px 10px; background: var(--card); border-radius: 6px; border: 1px solid var(--line); overflow-wrap: anywhere; }

@media (max-width: 640px) {
  .form-grid { grid-template-columns: 1fr; gap: 5px; }
  .form-grid label { margin-top: 5px; }
  .apikey-value-row { flex-direction: column; align-items: stretch; }
}
</style>
