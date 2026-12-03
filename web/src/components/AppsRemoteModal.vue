<!--
  Remote template-catalog dialog for Apps.vue (source URL, update check, built-in
  overrides), mounted as an async chunk when the operator opens it. The parent
  owns the loaded source info, the busy flag and every request, because the
  toolbar's "check updates" button and the store cards' "restore built-in"
  button drive the same state; this component renders it and reports clicks.
-->
<template>
  <div class="modal-bg" @click.self="emit('close')" role="presentation">
    <div ref="panel" class="modal install-modal" role="dialog" aria-modal="true" aria-labelledby="apps-remote-title">
      <div class="modal-head">
        <h3 id="apps-remote-title" class="modal-title">{{ t('catalog_remote.title') }}</h3>
        <button type="button" @click="emit('close')">{{ t('common.close') }}</button>
      </div>
      <p class="modal-desc">{{ t('catalog_remote.source_help') }}</p>
      <div class="form-grid">
        <label class="form-label">{{ t('catalog_remote.source_url') }}</label>
        <div class="form-field" style="display:flex;gap:8px">
          <input
            v-model.trim="urlModel"
            type="text"
            :placeholder="t('catalog_remote.source_ph')"
            style="flex:1"
            :aria-label="t('catalog_remote.source_url')"
          />
          <button type="button" :disabled="busy" @click="emit('save')">{{ t('catalog_remote.save') }}</button>
        </div>
      </div>
      <p class="sub-line" style="margin-top:8px">{{ t('catalog_remote.security_note') }}</p>
      <div class="app-actions" style="margin:10px 0">
        <button type="button" class="primary" :disabled="busy" @click="emit('check')">
          {{ busy ? t('catalog_remote.checking') : t('catalog_remote.check_updates') }}
        </button>
      </div>
      <!-- role=alert: the source config loads after the modal already holds
           focus, and a failure used to leave it silently blank — neither the
           "not configured" line nor the overrides list rendered, so a dead
           read looked like a fresh install. -->
      <div v-if="error" class="tpl-danger" role="alert">
        <div>{{ t('catalog_remote.load_failed') }}</div>
        <div class="sub mono" style="margin-top:4px">{{ finiteText(error) }}</div>
      </div>
      <p v-if="info && !recGet(info, 'configured') && !url" class="sub-line">
        {{ t('catalog_remote.not_configured') }}
      </p>
      <p v-if="finiteText(asRecord(info)?.last_check, '')" class="sub-line">
        {{ t('catalog_remote.last_check') }}: {{ finiteText(recGet(info, 'last_check')) }}
        <template v-if="recGet(info, 'last_result')">
          · {{ remoteSummaryLine(t, recGet(info, 'last_result')) }}
        </template>
      </p>
      <div v-if="result" class="notes" role="status" style="margin-bottom:10px">
        {{ remoteSummaryLine(t, result) }}
        <ul v-if="asArray(recGet(result, 'rejected')).length" class="plain-list mono" style="margin-top:6px">
          <li v-for="r in asArray(recGet(result, 'rejected'))" :key="finiteText(recGet(r, 'id'))">
            {{ finiteText(recGet(r, 'id')) }} — {{ t(`catalog_remote.reject_${recGet(r, 'reason')}`) }}
          </li>
        </ul>
      </div>
      <section v-if="asArray(asRecord(info)?.overrides).length">
        <h4 class="modal-title" style="font-size:14px;margin:8px 0">{{ t('catalog_remote.overrides_title') }}</h4>
        <table class="mini-table">
          <thead><tr><th>id</th><th>{{ t('catalog_remote.col_version') }}</th><th><span class="sr-only">{{ t('common.actions') }}</span></th></tr></thead>
          <tbody>
            <tr v-for="o in asArray(recGet(info, 'overrides'))" :key="finiteText(recGet(o, 'id'))">
              <td class="mono">{{ finiteText(recGet(o, 'id')) }}</td>
              <td class="mono">{{ finiteText(recGet(o, 'version')) }}</td>
              <td>
                <button type="button" class="act-btn" :disabled="busy" @click="emit('restore', o)">
                  {{ t('catalog_remote.restore_builtin') }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </section>
      <p v-else-if="info" class="sub-line">{{ t('catalog_remote.no_overrides') }}</p>
    </div>
  </div>
</template>

<script setup>
import { computed, ref } from 'vue'
import { injectI18n } from '../i18n'
import { asArray, asRecord, finiteText, recGet } from '../lib/finite'
import { remoteSummaryLine } from '../lib/catalogRemote'
import { useDismissable } from '../composables/useDismissable'

const props = defineProps({
  /** GET /api/catalog/remote payload, null until it has loaded. */
  info: { type: Object, default: null },
  /** Why that load failed, '' when it did not. */
  error: { type: String, default: '' },
  /** Outcome of the last "check for updates" in this session. */
  result: { type: Object, default: null },
  busy: { type: Boolean, default: false },
  /** The source URL being edited (v-model:url). */
  url: { type: String, default: '' },
})
const emit = defineEmits(['close', 'save', 'check', 'restore', 'update:url'])

// Not defineModel(): its useModel helper would add to the vendor chunk every page loads.
const urlModel = computed({
  get: () => props.url,
  set: (value) => emit('update:url', value),
})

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
  max-height: 85vh;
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

.sub-line {
  font-size: 11px;
  color: var(--sub);
  margin-top: 2px;
  line-height: 1.35;
}

.act-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 26px;
  padding: 0 9px;
  font-size: 12px;
  font-weight: 600;
  border-radius: var(--radius-sm);
  border: 1px solid var(--btn-border);
  background: var(--btn);
  color: var(--txt);
  cursor: pointer;
  white-space: nowrap;
  text-decoration: none;
  line-height: 1;
}

.act-btn:hover {
  border-color: var(--accent);
}

.act-btn.primary {
  background: var(--accent-fill);
  border-color: var(--accent-fill);
  color: var(--on-accent);
}

.act-btn:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

.plain-list {
  margin: 0;
  padding-left: 18px;
  font-size: 12px;
  line-height: 1.5;
  word-break: break-all;
}

.mini-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 11px;
}

.mini-table th,
.mini-table td {
  text-align: left;
  padding: 5px 6px;
  border-bottom: 1px solid var(--line);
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
