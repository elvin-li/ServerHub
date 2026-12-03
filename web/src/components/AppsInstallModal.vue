<!--
  Install dialog for one catalog template, mounted by Apps.vue (as an async
  chunk) when "Deploy" is pressed. The parent owns the template, the variable
  values, the install log and the request itself (doInstall), so its page-wide
  `busy` flag and generation counters stay in one place; this component only
  renders them and reports what the operator did.
-->
<template>
  <div class="modal-bg" @click.self="emit('close')" role="presentation">
    <div ref="panel" class="modal install-modal" role="dialog" aria-modal="true" aria-labelledby="apps-install-title">
      <div class="modal-head">
        <h3 id="apps-install-title" class="modal-title">{{ t('apps.deploy') }} · {{ finiteText(recGet(tpl, 'name')) }}</h3>
        <button type="button" @click="emit('close')">{{ t('common.close') }}</button>
      </div>
      <p class="modal-desc">{{ finiteText(recGet(tpl, 'desc')) }}</p>
      <p v-if="finiteText(recGet(tpl, 'notes'), '')" class="notes">{{ finiteText(recGet(tpl, 'notes')) }}</p>
      <!-- Elevated-access compose directives found when the remote template
           was synced: accepted (the admin's source choice is the trust
           root), but never silently. -->
      <div v-if="asArray(recGet(tpl, 'compose_warnings')).length" class="tpl-danger" role="alert">
        <strong>{{ t('catalog_remote.warn_title') }}</strong>
        {{ asArray(recGet(tpl, 'compose_warnings')).map((w) => finiteText(w, '')).filter(Boolean).map((w) => t(`catalog_remote.warn_${w}`)).join(' · ') }}
      </div>
      <p v-if="recGet(tpl, 'source') === 'remote' && recGet(tpl, 'builtin_available')" class="tpl-danger" role="alert">
        {{ t('catalog_remote.overrides_builtin_note') }}
      </p>
      <p v-if="recGet(tpl, 'kind') === 'native'" class="path-line mono">
        → {{ t('apps.native_install') }} · {{ finiteText(recGet(tpl, 'method'), '') || 'system' }}{{ finiteText(recGet(tpl, 'package'), '') ? ` · ${finiteText(recGet(tpl, 'package'))}` : '' }}
      </p>
      <p v-else class="path-line mono">→ ~/Services/{{ finiteText(recGet(tpl, 'id')) }}/docker-compose.yml</p>

      <div v-if="asArray(recGet(tpl, 'vars')).length" class="form-grid">
        <template v-for="v in asArray(recGet(tpl, 'vars'))" :key="finiteText(recGet(v, 'name'))">
          <label class="form-label">{{ finiteText(recGet(v, 'label'), '') || finiteText(recGet(v, 'name')) }}</label>
          <div class="form-field">
            <!-- The form-label beside this grid cell is not associated (no for/id), so
                 the input had no accessible name; mirror the label's text. -->
            <input
              :value="vars[recGet(v, 'name')]"
              @input="emit('set-var', recGet(v, 'name'), $event.target.value)"
              :type="recGet(v, 'secret') ? 'password' : 'text'"
              :aria-label="finiteText(recGet(v, 'label'), '') || finiteText(recGet(v, 'name'))"
              :placeholder="recGet(v, 'default') === '' && recGet(v, 'secret') ? t('apps.auto_password') : (recGet(v, 'required') === false ? t('apps.optional') : '')"
            />
            <div v-if="finiteText(recGet(v, 'help'), '')" class="field-help">{{ finiteText(recGet(v, 'help')) }}</div>
          </div>
        </template>
      </div>
      <p v-else class="modal-desc">{{ t('apps.no_vars') }}</p>

      <div class="app-actions" style="margin-top:14px">
        <button type="button" class="primary" :disabled="busy" @click="emit('install')">{{ t('apps.confirm_deploy') }}</button>
        <button type="button" @click="emit('close')">{{ t('common.cancel') }}</button>
      </div>
      <pre v-if="log" class="install-log" role="log" aria-live="polite">{{ finiteText(log) }}</pre>
      <!-- Fixed upstream first-run login (cannot be preset via env): shown on
           the success panel so nobody has to dig it out of the notes, with a
           change-it-now reminder. -->
      <div v-if="creds" class="tpl-danger first-run-creds" role="alert">
        <strong>{{ t('apps.first_run_creds_title') }}</strong>
        <span class="mono">{{ finiteText(creds) }}</span>
        <span>{{ t('apps.first_run_creds_hint') }}</span>
      </div>
      <a
        v-if="url"
        class="btn primary open-url"
        :href="hrefText(url)"
        target="_blank"
        rel="noopener"
      >{{ t('apps.open_url') }} · {{ finiteText(url) }}</a>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { injectI18n } from '../i18n'
import { asArray, finiteText, hrefText, recGet } from '../lib/finite'
import { useDismissable } from '../composables/useDismissable'

defineProps({
  /** The catalog template being installed. */
  tpl: { type: Object, required: true },
  /** Current value of each template variable, keyed by variable name. */
  vars: { type: Object, default: () => ({}) },
  /** Install progress / result text shown under the buttons. */
  log: { type: String, default: '' },
  /** Where the installed app can be opened, once known. */
  url: { type: String, default: '' },
  /** Upstream first-run login of the just-installed template, if any. */
  creds: { type: String, default: '' },
  busy: { type: Boolean, default: false },
})
const emit = defineEmits(['close', 'install', 'set-var'])

const { t } = injectI18n()
const panel = ref(null)

// The parent v-ifs this component, so its lifetime is the dialog's open state.
useDismissable(() => true, () => emit('close'), panel)
</script>

<style scoped>
.app-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: auto;
  padding-top: 10px;
  border-top: 1px solid var(--line);
  align-items: center;
}

.app-actions button,
.app-actions .btn {
  font-size: 12px;
  white-space: nowrap;
  flex: 0 0 auto;
}

/* Modal */

.install-modal {
  max-height: 85dvh;
  max-width: min(560px, 100%);
  overflow: auto;
  color: var(--txt);
  background: var(--card);
}

.modal-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 10px;
}

.modal-title {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  color: var(--txt);
  line-height: 1.35;
  white-space: normal;
  word-break: break-word;
}

.modal-desc {
  margin: 0 0 10px;
  font-size: 13px;
  line-height: 1.5;
  color: var(--sub);
  white-space: normal;
}

.path-line {
  font-size: 11px;
  color: var(--sub);
  margin: 0 0 12px;
  word-break: break-all;
}

.form-grid {
  display: grid;
  grid-template-columns: minmax(100px, 130px) 1fr;
  gap: 10px 12px;
  align-items: start;
  font-size: 13px;
}

.form-label {
  color: var(--sub);
  padding-top: 8px;
  line-height: 1.35;
  word-break: break-word;
}

.form-field input {
  width: 100%;
  box-sizing: border-box;
}

.field-help {
  font-size: 11px;
  color: var(--sub);
  margin-top: 3px;
  line-height: 1.4;
}

.notes {
  font-size: 12px;
  color: var(--txt);
  background: color-mix(in srgb, var(--warn) 12%, var(--card));
  border-left: 3px solid var(--warn);
  padding: 8px 10px;
  margin: 0 0 10px;
  white-space: pre-wrap;
  line-height: 1.5;
  word-break: break-word;
}

/* Red, not amber: elevated-access directives in a remote template deserve a
   louder tone than ordinary install notes. */

.tpl-danger {
  font-size: 12px;
  color: var(--down-text);
  background: color-mix(in srgb, var(--down) 10%, var(--card));
  border-left: 3px solid var(--down);
  padding: 8px 10px;
  margin: 0 0 10px;
  line-height: 1.5;
  word-break: break-word;
}

.tpl-danger strong {
  display: block;
  margin-bottom: 2px;
}

.first-run-creds {
  margin-top: 10px;
}

.first-run-creds .mono {
  display: block;
  font-size: 14px;
  font-weight: 700;
  margin: 2px 0;
  user-select: all;
}

.install-log {
  margin-top: 12px;
  max-height: 220px;
  overflow: auto;
  font-size: 12px;
  line-height: 1.45;
  white-space: pre-wrap;
  word-break: break-word;
  color: var(--txt);
  background: var(--bg);
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 10px;
}

.open-url {
  margin-top: 10px;
  display: inline-block;
  word-break: break-all;
}

@media (max-width: 640px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
  .form-label {
    padding-top: 0;
  }
  .install-modal { max-width: 100%; }
}
</style>
