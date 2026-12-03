<!--
  Detail drawer of one managed app (actions, stored credential, Cloudflare Tunnel
  panel, ports, mounts, ...), mounted by Apps.vue as an async chunk the first
  time a row is opened.

  The drawer is a view onto the page's own state: opening it does a page-wide
  `busy` read, the credential and tunnel panels share the page's generation
  counters, and Cloudflare actions write the same `detail` the table reads. So
  instead of re-plumbing ~40 props and events, Apps.vue provides that state and
  the handlers as one `appsDrawer` context object and this file only renders it.
-->
<template>
  <div class="drawer-bg" @click.self="closeDetail" role="presentation">
    <aside ref="detailPanel" class="drawer" role="dialog" aria-modal="true" aria-labelledby="apps-detail-title" tabindex="-1">
      <div class="drawer-head">
        <div>
          <h2 id="apps-detail-title" class="drawer-title">{{ finiteText(recGet(detail, 'name')) }}</h2>
          <div class="app-badges" style="margin-top:6px">
            <span class="chip" :class="kindChip(recGet(detail, 'kind'))">{{ kindLabel(recGet(detail, 'kind')) }}</span>
            <span class="chip" :class="recGet(detail, 'state') === 'ok' ? 'chip-ok' : (recGet(detail, 'state') === 'warn' ? 'chip-warn' : 'chip-muted')">{{ stateLabel(recGet(detail, 'state')) }}</span>
          </div>
        </div>
        <button type="button" @click="closeDetail">{{ t('common.close') }}</button>
      </div>
  
      <div class="drawer-actions">
        <button v-if="canAct(detail, 'start')" type="button" class="primary" :disabled="busy" @click="doManagedAction(detail, 'start')">{{ t('apps.act_start') }}</button>
        <button v-if="canAct(detail, 'stop')" type="button" :disabled="busy" @click="doManagedAction(detail, 'stop')">{{ t('apps.act_stop') }}</button>
        <button v-if="canAct(detail, 'restart')" type="button" :disabled="busy" @click="doManagedAction(detail, 'restart')">{{ t('apps.act_restart') }}</button>
        <button v-if="canAct(detail, 'update')" type="button" :disabled="busy" @click="doManagedAction(detail, 'update')">{{ t('apps.act_update') }}</button>
        <button type="button" @click="openManagedLogs(detail)">{{ t('apps.logs') }}</button>
        <button v-if="openUrl(detail)" type="button" class="primary" :disabled="busy" @click="launchOpen(detail)">{{ t('apps.open_url') }}</button>
        <button type="button" class="danger" :disabled="busy" @click="doManagedUninstall(detail)">{{ t('apps.uninstall') }}</button>
      </div>
  
      <section class="drawer-sec credential-sec">
        <div class="credential-title">
          <h3>{{ t('apps.credentials') }}</h3>
          <span v-if="credential?.has_password" class="chip chip-ok">{{ t('apps.credential_saved') }}</span>
          <span v-else class="chip chip-muted">{{ t('apps.credential_not_saved') }}</span>
        </div>
        <p class="sub-line credential-hint">
          {{ recGet(credential, 'can_apply') ? t('apps.credential_apply_hint') : t('apps.credential_store_hint') }}
        </p>
        <div class="credential-grid">
          <label>{{ t('settings.username') }}</label>
          <input v-model.trim="credentialForm.username" type="text" autocomplete="username" maxlength="128" :aria-label="t('settings.username')" />
          <label>{{ t('settings.new_password') }}</label>
          <div class="credential-password-input">
            <input v-model="credentialForm.password" :type="showCredentialPassword ? 'text' : 'password'" autocomplete="new-password" minlength="8" :aria-label="t('settings.new_password')" />
            <button type="button" @click="generateCredentialPassword">{{ t('apps.credential_generate') }}</button>
            <button type="button" @click="showCredentialPassword = !showCredentialPassword">
              {{ showCredentialPassword ? t('apps.credential_hide') : t('apps.credential_show') }}
            </button>
          </div>
          <label>{{ t('settings.confirm_password') }}</label>
          <input v-model="credentialForm.confirm" :type="showCredentialPassword ? 'text' : 'password'" autocomplete="new-password" minlength="8" :aria-label="t('settings.confirm_password')" />
          <label>URL</label>
          <input v-model.trim="credentialForm.url" type="text" autocomplete="url" aria-label="URL" />
          <label>{{ t('apps.credential_notes') }}</label>
          <textarea v-model="credentialForm.notes" rows="2" maxlength="1000" :aria-label="t('apps.credential_notes')"></textarea>
        </div>
        <p class="sub-line credential-security">{{ t('apps.credential_security') }}</p>
        <!-- The form falls back to a hardcoded username and empty notes, so a
             failed read must disable Save rather than let it overwrite the
             stored record with those defaults. -->
        <div v-if="credentialError" class="placeholder" role="alert" style="margin-bottom:8px">
          <div>{{ t('apps.credential_load_failed') }}</div>
          <div class="sub mono" style="margin-top:4px">{{ finiteText(credentialError) }}</div>
        </div>
        <div class="credential-actions">
          <button
            v-if="recGet(credential, 'can_apply')"
            type="button"
            class="primary"
            :disabled="credentialBusy || !credentialLoaded"
            @click="saveCredential(true)"
          >{{ t('apps.credential_apply_save') }}</button>
          <button type="button" :disabled="credentialBusy || !credentialLoaded" @click="saveCredential(false)">
            {{ t('apps.credential_save_only') }}
          </button>
          <button
            v-if="credential?.has_password"
            type="button"
            class="danger"
            :disabled="credentialBusy"
            @click="deleteCredential"
          >{{ t('apps.credential_delete') }}</button>
        </div>
      </section>
  
      <!-- Cloudflare Tunnel panel -->
      <section class="drawer-sec" v-if="recGet(detail, 'source_id') === 'native-cloudflared' || recGet(detail, 'cloudflared')">
        <h3>{{ t('apps.cf_title') }}</h3>
        <p class="sub-line" style="margin-bottom:10px">
          {{ t('apps.cf_hint') }}
          <a href="https://one.dash.cloudflare.com/" target="_blank" rel="noopener">{{ t('apps.cf_zero_trust') }}</a>
          {{ t('apps.cf_hint_tail') }}
        </p>
        <div class="app-badges" style="margin-bottom:10px">
          <span class="chip" :class="recGet(cfStatus, 'logged_in') ? 'chip-ok' : 'chip-muted'">
            {{ recGet(cfStatus, 'logged_in') ? t('apps.cf_signed_in') : t('apps.cf_signed_out') }}
          </span>
          <span class="chip" :class="recGet(cfStatus, 'running') ? 'chip-ok' : 'chip-muted'">
            {{ recGet(cfStatus, 'running') ? t('apps.cf_tunnel_running') : t('apps.cf_tunnel_stopped') }}
          </span>
          <span v-if="recGet(cfStatus, 'has_token') && recGet(cfStatus, 'token_ok') === false" class="chip chip-warn">
            {{ t('apps.cf_token_invalid') }}
          </span>
          <span v-else-if="!recGet(cfStatus, 'running') && recGet(cfStatus, 'crash_loop')" class="chip chip-warn">
            {{ t('apps.cf_crash_loop') }}
          </span>
          <span v-if="recGet(cfStatus, 'active_tunnel')" class="chip chip-muted mono">{{ finiteText(recGet(cfStatus, 'active_tunnel')) }}</span>
        </div>
  
        <div class="credential-actions" style="margin-bottom:12px;flex-wrap:wrap;gap:8px">
          <button type="button" :disabled="busy || cfBusy" @click="cfLogin">{{ t('apps.cf_login') }}</button>
          <button type="button" :disabled="busy || cfBusy" @click="cfRefresh">{{ t('apps.cf_refresh') }}</button>
          <button type="button" class="primary" :disabled="busy || cfBusy || !cfSelectedTunnel" @click="cfStartSelected">
            {{ t('apps.cf_start_selected') }}
          </button>
          <button type="button" :disabled="busy || cfBusy || !cfStatus.running" @click="cfStop">{{ t('apps.act_stop') }}</button>
          <button type="button" :disabled="busy || cfBusy" @click="cfRestart">{{ t('apps.act_restart') }}</button>
          <button type="button" :disabled="busy || cfBusy" @click="openManagedLogs(detail)">{{ t('apps.logs') }}</button>
        </div>
  
        <div v-if="recGet(cfStatus, 'login_url')" class="notes" role="status" style="margin-bottom:10px;word-break:break-all">
          {{ t('apps.cf_open_link') }}
          <a :href="hrefText(recGet(cfStatus, 'login_url'))" target="_blank" rel="noopener">{{ finiteText(recGet(cfStatus, 'login_url')) }}</a>
          <div class="sub-line" style="margin-top:6px">{{ t('apps.cf_after_auth') }}</div>
        </div>
  
        <div class="form-grid" style="margin-bottom:10px">
          <label class="form-label">{{ t('apps.cf_existing_tunnel') }}</label>
          <div class="form-field">
            <select v-model="cfSelectedTunnel" :disabled="cfBusy" style="width:100%;padding:8px;border-radius:8px" :aria-label="t('apps.cf_existing_tunnel')">
              <option value="">{{ t('apps.cf_select_ph') }}</option>
              <option v-for="tn in asArray(recGet(cfStatus, 'tunnels'))" :key="finiteText(recGet(tn, 'id'))" :value="recGet(tn, 'name')">
                {{ finiteText(recGet(tn, 'name')) }} ({{ String(finiteText(recGet(tn, 'id'))).slice(0, 8) }}…){{ recGet(tn, 'active') ? ` · ${t('apps.cf_connected')}` : '' }}
              </option>
            </select>
            <!-- Error vs empty: a failed tunnel-list fetch used to render as
                 "No tunnels found", silently hiding the failure. -->
            <div class="field-help" v-if="!asArray(recGet(cfStatus, 'tunnels')).length" role="status">
              <template v-if="recGet(cfStatus, 'logged_in') && finiteText(recGet(cfStatus, 'tunnels_error'), '')">{{ t('apps.cf_tunnels_failed') }} {{ finiteText(recGet(cfStatus, 'tunnels_error'), '') }}</template>
              <template v-else>{{ recGet(cfStatus, 'logged_in') ? t('apps.cf_no_tunnels') : t('apps.cf_login_to_list') }}</template>
            </div>
          </div>
          <label class="form-label">{{ t('apps.cf_new_tunnel') }}</label>
          <div class="form-field" style="display:flex;gap:8px">
            <input v-model.trim="cfNewName" type="text" :placeholder="t('apps.cf_new_name_ph')" maxlength="64" style="flex:1"  :aria-label="t('apps.cf_new_name_ph')"/>
            <button type="button" :disabled="cfBusy || !cfNewName" @click="cfCreate">{{ t('apps.cf_create') }}</button>
          </div>
          <label class="form-label">{{ t('apps.cf_paste_token') }}</label>
          <div class="form-field">
            <input v-model.trim="cfToken" type="password" placeholder="Zero Trust → Tunnels → Install token" :aria-label="t('apps.cf_paste_token')" />
            <div class="field-help">{{ t('apps.cf_token_help') }}</div>
          </div>
        </div>
        <div class="credential-actions" style="margin-bottom:10px">
          <button type="button" class="primary" :disabled="cfBusy || !cfToken" @click="cfStartToken">{{ t('apps.cf_start_token') }}</button>
        </div>
  
        <div class="form-grid">
          <label class="form-label">{{ t('apps.cf_dns_route') }}</label>
          <div class="form-field" style="display:flex;gap:8px;flex-wrap:wrap">
            <input v-model.trim="cfDnsHost" type="text" placeholder="ha.example.com" style="flex:1;min-width:160px" :aria-label="t('apps.cf_dns_route')" />
            <button type="button" :disabled="cfBusy || !cfSelectedTunnel || !cfDnsHost" @click="cfRouteDns">{{ t('apps.cf_bind_dns') }}</button>
          </div>
          <div class="field-help">{{ t('apps.cf_dns_help') }}</div>
        </div>
        <pre v-if="cfMsg" class="install-log" style="margin-top:12px;max-height:180px" role="log" aria-live="polite">{{ finiteText(cfMsg) }}</pre>
      </section>
  
      <section class="drawer-sec" v-if="recGet(detail, 'kind') !== 'vm'">
        <h3>{{ t('apps.col_autostart') }}</h3>
        <div class="auto-toggle">
          <MacSwitch
            :checked="!!recGet(detail, 'autostart')"
            :disabled="busy"
            :aria-label="t('apps.col_autostart')"
            @change="toggleManagedAutostart({ id: recGet(detail, 'id'), name: recGet(detail, 'name'), kind: recGet(detail, 'kind'), autostart_id: recGet(detail, 'autostart_id'), source_id: recGet(detail, 'source_id') }, $event)"
          />
          <span>{{ t('apps.autostart_help') }}</span>
        </div>
      </section>
  
      <section class="drawer-sec" v-if="recGet(detail, 'path') || recGet(detail, 'compose_file') || recGet(detail, 'package') || recGet(detail, 'plist_hint')">
        <h3>{{ t('apps.sec_paths') }}</h3>
        <div class="kv-list mono">
          <div v-if="finiteText(recGet(detail, 'path'), '')"><span class="k">path</span>{{ finiteText(recGet(detail, 'path')) }}</div>
          <div v-if="finiteText(recGet(detail, 'compose_file'), '')"><span class="k">compose</span>{{ finiteText(recGet(detail, 'compose_file')) }}</div>
          <div v-if="finiteText(recGet(detail, 'package'), '')"><span class="k">package</span>{{ finiteText(recGet(detail, 'package')) }}</div>
          <div v-if="finiteText(recGet(detail, 'plist_hint'), '')"><span class="k">plist</span>{{ finiteText(recGet(detail, 'plist_hint')) }}</div>
          <div v-if="finiteText(recGet(detail, 'backend'), '')"><span class="k">backend</span>{{ finiteText(recGet(detail, 'backend')) }}</div>
          <div v-if="finiteText(recGet(detail, 'uuid'), '')"><span class="k">uuid</span>{{ finiteText(recGet(detail, 'uuid')) }}</div>
        </div>
      </section>
  
      <section class="drawer-sec" v-if="asArray(recGet(detail, 'data_paths')).length">
        <h3>{{ t('apps.sec_data') }}</h3>
        <ul class="plain-list mono">
          <li v-for="(p,i) in asArray(recGet(detail, 'data_paths'))" :key="finiteText(p) + ':' + i">{{ finiteText(p) }}</li>
        </ul>
      </section>
  
      <section class="drawer-sec" v-if="asArray(recGet(detail, 'databases')).length">
        <h3>{{ t('apps.sec_db') }}</h3>
        <ul class="plain-list mono">
          <li v-for="(d,i) in asArray(recGet(detail, 'databases'))" :key="finiteText(recGet(d, 'path')) + ':' + i">{{ finiteText(recGet(d, 'type')) }} · {{ finiteText(recGet(d, 'path')) }} <span v-if="recGet(d, 'mount')">→ {{ finiteText(recGet(d, 'mount')) }}</span></li>
        </ul>
      </section>
  
      <section class="drawer-sec" v-if="asArray(recGet(detail, 'ports')).length || asArray(recGet(detail, 'listening')).length">
        <h3>{{ t('apps.sec_ports') }}</h3>
        <table class="mini-table" v-if="asArray(recGet(detail, 'ports')).length">
          <thead><tr><th>{{ t('apps.col_ports') }}</th><th>{{ t('apps.col_target') }}</th><th>{{ t('apps.col_container') }}</th></tr></thead>
          <tbody>
            <tr v-for="(p,i) in asArray(recGet(detail, 'ports'))" :key="finiteText(recGet(p, 'published')) + ':' + finiteText(recGet(p, 'target')) + ':' + i">
              <td class="mono">{{ finiteText(recGet(p, 'published')) }}</td>
              <td class="mono">{{ finiteText(recGet(p, 'target')) }}</td>
              <td class="mono">{{ finiteText(recGet(p, 'container'), '') }}</td>
            </tr>
          </tbody>
        </table>
        <div v-if="asArray(recGet(detail, 'listening')).length" class="sub-line" style="margin-top:8px">
          {{ t('apps.listening') }}:
          <span v-for="(l,i) in asArray(recGet(detail, 'listening'))" :key="finiteText(recGet(l, 'name')) + ':' + i" class="mono"> {{ finiteText(recGet(l, 'name')) }} </span>
        </div>
      </section>
  
      <section class="drawer-sec" v-if="asArray(recGet(detail, 'networks')).length">
        <h3>{{ t('apps.sec_network') }}</h3>
        <table class="mini-table">
          <thead><tr><th>{{ t('apps.col_network') }}</th><th>IP</th><th>{{ t('apps.col_gateway') }}</th></tr></thead>
          <tbody>
            <tr v-for="(n,i) in asArray(recGet(detail, 'networks'))" :key="finiteText(recGet(n, 'network')) + ':' + finiteText(recGet(n, 'ip')) + ':' + i">
              <td class="mono">{{ finiteText(recGet(n, 'network')) }}</td>
              <td class="mono">{{ finiteText(recGet(n, 'ip')) }}</td>
              <td class="mono">{{ finiteText(recGet(n, 'gateway'), '') || finiteText(recGet(n, 'container'), '') }}</td>
            </tr>
          </tbody>
        </table>
      </section>
  
      <section class="drawer-sec" v-if="asArray(recGet(detail, 'mounts')).length">
        <h3>{{ t('apps.sec_mounts') }}</h3>
        <table class="mini-table">
          <thead><tr><th>{{ t('apps.col_src') }}</th><th>{{ t('apps.col_dst') }}</th><th>{{ t('apps.col_type') }}</th></tr></thead>
          <tbody>
            <tr v-for="(m,i) in asArray(recGet(detail, 'mounts'))" :key="finiteText(recGet(m, 'source')) + ':' + finiteText(recGet(m, 'destination')) + ':' + i">
              <td class="mono path-cell" :title="finiteText(recGet(m, 'source'))">{{ finiteText(recGet(m, 'source')) }}</td>
              <td class="mono">{{ finiteText(recGet(m, 'destination')) }}</td>
              <td>{{ finiteText(recGet(m, 'type')) }}</td>
            </tr>
          </tbody>
        </table>
      </section>
  
      <section class="drawer-sec" v-if="asArray(recGet(detail, 'containers')).length">
        <h3>{{ t('apps.sec_containers') }}</h3>
        <table class="mini-table">
          <thead><tr><th>{{ t('apps.col_name') }}</th><th>{{ t('apps.col_image') }}</th><th>{{ t('apps.col_state') }}</th><th>{{ t('apps.col_ports') }}</th></tr></thead>
          <tbody>
            <tr v-for="(c,i) in asArray(recGet(detail, 'containers'))" :key="finiteText(recGet(c, 'name')) + ':' + i">
              <td class="mono">{{ finiteText(recGet(c, 'name')) }}</td>
              <td class="mono path-cell">{{ finiteText(recGet(c, 'image')) }}</td>
              <td>{{ stateLabel(recGet(c, 'state')) }}</td>
              <td class="mono path-cell">{{ finiteText(recGet(c, 'ports')) }}</td>
            </tr>
          </tbody>
        </table>
      </section>
  
      <section class="drawer-sec" v-if="asArray(recGet(detail, 'ips')).length">
        <h3>{{ t('apps.sec_vm_ip') }}</h3>
        <div class="mono">{{ asArray(recGet(detail, 'ips')).map(ip => finiteText(ip, '')).filter(Boolean).join(', ') }}</div>
      </section>
  
      <section class="drawer-sec" v-if="asArray(recGet(detail, 'env_sample')).length">
        <h3>{{ t('apps.sec_env') }}</h3>
        <pre class="env-pre">{{ asArray(recGet(detail, 'env_sample')).map(n => finiteText(n, '')).filter(Boolean).join('\n') }}</pre>
      </section>
  
      <section class="drawer-sec" v-if="recGet(detail, 'notes')">
        <h3>{{ t('apps.sec_notes') }}</h3>
        <p class="notes">{{ finiteText(recGet(detail, 'notes')) }}</p>
      </section>
  
      <p class="sub-line" v-if="recGet(detail, 'host_ip')">{{ t('apps.host_ip_line', { ip: finiteText(recGet(detail, 'host_ip')) }) }}</p>
    </aside>
  </div>
</template>

<script setup>
import { inject, ref } from 'vue'
import { injectI18n } from '../i18n'
import { asArray, finiteText, hrefText, recGet } from '../lib/finite'
import { useDismissable } from '../composables/useDismissable'
import MacSwitch from './MacSwitch.vue'

const { t } = injectI18n()

const {
  busy,
  canAct,
  cfBusy,
  cfCreate,
  cfDnsHost,
  cfLogin,
  cfMsg,
  cfNewName,
  cfRefresh,
  cfRestart,
  cfRouteDns,
  cfSelectedTunnel,
  cfStartSelected,
  cfStartToken,
  cfStatus,
  cfStop,
  cfToken,
  closeDetail,
  credential,
  credentialBusy,
  credentialError,
  credentialForm,
  credentialLoaded,
  deleteCredential,
  detail,
  doManagedAction,
  doManagedUninstall,
  generateCredentialPassword,
  kindChip,
  kindLabel,
  launchOpen,
  openManagedLogs,
  openUrl,
  saveCredential,
  showCredentialPassword,
  stateLabel,
  toggleManagedAutostart,
} = inject('appsDrawer')

const detailPanel = ref(null)

// Same contract as the dialogs: Escape closes, focus moves in and returns to the
// row that opened it. An action or a Cloudflare refresh replaces the `detail`
// record while the drawer stays open; keying on the record's id moves focus in
// only when the drawer opens or switches to another app, so the switch the user
// just toggled (or a field they are typing in) keeps focus.
useDismissable(detail, closeDetail, detailPanel, {
  focusKey: () => recGet(detail.value, 'id'),
})
</script>

<style scoped>
/* Uniform chips — same height/padding/radius for native/recommended/installed */

.app-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  flex: 0 0 auto;
  justify-content: flex-start;
  align-items: center;
}

.chip {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  box-sizing: border-box;
  height: 20px;
  min-width: 2.2em;
  padding: 0 7px;
  border-radius: var(--radius-sm);
  font-size: 11px;
  font-weight: 600;
  line-height: 1;
  white-space: nowrap;
  border: 1px solid var(--line);
  background: var(--btn);
  color: var(--txt);
}

/* Mixed toward --txt like the branded chips below:
   the raw --ok on its own 16% tint is ~2:1 for this 10px text. */

.chip-native {
  background: color-mix(in srgb, var(--ok) 16%, var(--card));
  border-color: color-mix(in srgb, var(--ok) 40%, var(--line));
  /* var(--ok) on its own 16% tint is 1.9:1 — the least legible text in the
     panel. --ok-text keeps the green reading as "native" on both palettes
     while clearing WCAG AA. */
  color: var(--ok-text);
}

/* Brand-hue inks mixed toward --txt, like the --*-text tokens in styles.css:
   the literal inks these shipped with (#1a6fb0 / #b45309 / #7c4fe0) were
   darkened for light cards only — on the dark themes they measured 1.7-3.0:1,
   and the per-theme #7ec8ff override that patched .chip-docker also applied
   in *light* system mode (1.7:1 on white). The percentages are the largest
   that clear 4.5:1 on the chip's own tint in every theme
   (theme/contrast.test.js measures them). */

.chip-docker {
  background: color-mix(in srgb, #2496ed 12%, var(--card));
  border-color: color-mix(in srgb, #2496ed 35%, var(--line));
  color: color-mix(in srgb, #2496ed 50%, var(--txt));
}

.chip-launchd {
  background: color-mix(in srgb, #d97706 12%, var(--card));
  border-color: color-mix(in srgb, #d97706 35%, var(--line));
  color: color-mix(in srgb, #d97706 50%, var(--txt));
}

.chip-feat {
  background: color-mix(in srgb, var(--accent) 14%, var(--card));
  border-color: color-mix(in srgb, var(--accent) 40%, var(--line));
  /* The ink sized for a 14% accent wash; raw --accent-hover is 2.8-4.2:1 on
     this tint in eight of the eleven palettes. */
  color: var(--on-accent-wash);
}

.chip-ok {
  background: color-mix(in srgb, var(--ok) 16%, var(--card));
  border-color: color-mix(in srgb, var(--ok) 40%, var(--line));
  color: var(--ok-text);
}

.chip-warn {
  background: color-mix(in srgb, var(--warn) 16%, var(--card));
  border-color: color-mix(in srgb, var(--warn) 45%, var(--line));
  color: var(--warn-text);
}

.chip-muted {
  background: var(--btn);
  border-color: var(--line);
  color: var(--sub);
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

.sub-line {
  font-size: 11px;
  color: var(--sub);
  margin-top: 2px;
  line-height: 1.35;
}

.ports-cell, .path-cell {
  max-width: 200px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 11px;
}

.auto-toggle {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
  color: var(--txt);
  user-select: none;
}

/* Detail drawer */

.drawer-bg {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.4);
  z-index: 80;
  display: flex;
  justify-content: flex-end;
}

.drawer {
  width: min(480px, 100%);
  max-width: 100%;
  height: 100%;
  background: var(--card);
  color: var(--txt);
  border-left: 1px solid var(--line);
  overflow: auto;
  padding: 16px 18px 40px;
  box-sizing: border-box;
}

.drawer-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 12px;
}

.drawer-title {
  margin: 0;
  font-size: 18px;
  font-weight: 700;
  line-height: 1.3;
  word-break: break-word;
}

.drawer-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 16px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--line);
}

.drawer-sec {
  margin-bottom: 16px;
}

.drawer-sec h3 {
  margin: 0 0 8px;
  font-size: 13px;
  font-weight: 700;
  color: var(--sub);
}

.credential-sec {
  padding: 10px;
  border: 1px solid var(--line);
  border-radius: 6px;
  background: var(--bg);
}

.credential-title { display: flex; align-items: center; justify-content: space-between; gap: 8px; }

.credential-title h3 { margin: 0; }

.credential-hint { margin: 5px 0 9px; line-height: 1.45; }

.credential-grid { display: grid; grid-template-columns: 92px minmax(0, 1fr); gap: 7px 9px; align-items: center; }

.credential-grid label { color: var(--sub); font-size: 11px; }

.credential-grid input, .credential-grid textarea { width: 100%; box-sizing: border-box; }

.credential-grid textarea { resize: vertical; min-height: 48px; }

.credential-password-input { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; gap: 4px; }

.credential-password-input button { padding: 4px 7px; font-size: 10px; }

.credential-security { margin: 8px 0; line-height: 1.4; }

.credential-actions { display: flex; flex-wrap: wrap; gap: 6px; }

.kv-list .k {
  display: inline-block;
  min-width: 72px;
  color: var(--sub);
  margin-right: 8px;
}

.kv-list div {
  margin-bottom: 4px;
  font-size: 12px;
  word-break: break-all;
  line-height: 1.4;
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

.env-pre {
  font-size: 11px;
  max-height: 160px;
  overflow: auto;
  background: var(--bg);
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 8px;
  white-space: pre-wrap;
  word-break: break-all;
  margin: 0;
}

@media (max-width: 640px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
  .form-label {
    padding-top: 0;
  }
  .drawer {
    width: 100%;
  }
  .credential-grid { grid-template-columns: 1fr; gap: 4px; }
  .credential-grid label { margin-top: 4px; }
  .credential-password-input { grid-template-columns: 1fr 1fr; }
  .credential-password-input input { grid-column: 1 / -1; }
}
</style>
