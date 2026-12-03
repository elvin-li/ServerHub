<template>
  <div class="apps-page">
    <div class="page-title">
      <h1>{{ t('apps.title') }}</h1>
      <span class="meta">
        {{ t('apps.meta') }}
        · {{ finiteN(recGet(overview, 'total'), asArray(catalog).length) }} {{ t('apps.templates') }}
        · {{ finiteN(recGet(overview, 'installed'), 0) }} {{ t('apps.installed_n') }}
      </span>
    </div>

    <div class="tabs">
      <button :class="{ active: tab === 'managed' }" :aria-pressed="tab === 'managed'" @click="tab = 'managed'; loadManaged()">{{ t('apps.tab_managed') }}</button>
      <button :class="{ active: tab === 'autostart' }" :aria-pressed="tab === 'autostart'" @click="tab = 'autostart'; loadAutostart()">{{ t('apps.tab_autostart') }}</button>
      <button :class="{ active: tab === 'catalog' }" :aria-pressed="tab === 'catalog'" @click="tab = 'catalog'; loadCatalog()">{{ t('apps.tab_catalog') }}</button>
    </div>
    <!-- Catalog / App Store -->
    <template v-if="tab === 'catalog'">
      <div class="toolbar apps-toolbar">
        <input v-model="q" type="text" class="search" :placeholder="t('apps.search_ph')"  :aria-label="t('apps.search_ph')"/>
        <!-- role=status: the count is the only feedback the search box, category
             select and toggles give, and it changed silently for a screen
             reader. Same pattern as the Services filter count. -->
        <span class="meta-count" role="status">{{ finiteN(asArray(filtered).length) }} / {{ finiteN(asArray(catalog).length) }}</span>
        <select v-model="cat" class="cat-select" :aria-label="t('apps.filter_category')">
          <option v-for="c in asArray(categories)" :key="finiteText(recGet(c, 'id'))" :value="recGet(c, 'id')">
            {{ catLabel(recGet(c, 'id')) }}{{ countLabel(recGet(c, 'id')) }}
          </option>
        </select>
        <label class="chk"><input type="checkbox" v-model="onlyFeatured" /> {{ t('apps.featured_only') }}</label>
        <label class="chk"><input type="checkbox" v-model="hideInstalled" /> {{ t('apps.hide_installed') }}</label>
        <button type="button" @click="loadCatalog">{{ t('common.refresh') }}</button>
        <button type="button" @click="openRemoteModal">{{ t('catalog_remote.title') }}</button>
        <button type="button" :disabled="remoteBusy" @click="checkRemoteUpdates">
          {{ remoteBusy ? t('catalog_remote.checking') : t('catalog_remote.check_updates') }}
        </button>
        <router-link class="btn" to="/compose">{{ t('apps.compose_editor') }}</router-link>
        <router-link class="btn" to="/containers">{{ t('nav.docker') }}</router-link>
      </div>

      <div class="cat-pills">
        <button
          v-for="c in asArray(quickCats)"
          :key="finiteText(recGet(c, 'id'))"
          type="button"
          class="cat-pill"
          :class="{ active: cat === recGet(c, 'id') }"
          :aria-pressed="cat === recGet(c, 'id')"
          @click="cat = recGet(c, 'id')"
        >{{ catLabel(recGet(c, 'id')) }}{{ countLabel(recGet(c, 'id')) }}</button>
      </div>

      <!-- Above the grid: on a failed refresh the cards below are the *stale*
           listing, and the failure banner used to render underneath them —
           off-screen on any populated catalog, so the page looked healthy
           while showing old data. Same placement the Managed tab uses.
           role=status on the placeholders: the empty/no-match split is the
           grid's only answer to a filter change and it changed silently for
           a screen reader (the same treatment the filter count carries). -->
      <LoadFailure v-if="catalogError" :detail="catalogError" :retry="loadCatalog" :busy="busy" />
      <div v-else-if="!catalogLoaded" class="placeholder" role="status">{{ t('common.loading') }}</div>
      <div v-else-if="!asArray(filtered).length" class="placeholder" role="status">
        {{ asArray(catalog).length ? t('common.no_match') : t('apps.empty') }}
      </div>
      <div class="app-grid">
        <article
          v-for="tpl in asArray(filtered)"
          :key="finiteText(recGet(tpl, 'id'))"
          class="app-card"
          :class="{
            featured: recGet(tpl, 'featured'),
            installed: recGet(tpl, 'installed'),
            native: recGet(tpl, 'kind') === 'native',
          }"
        >
          <header class="app-head">
            <h3 class="app-title" :title="finiteText(recGet(tpl, 'name'))">{{ finiteText(recGet(tpl, 'name')) }}</h3>
            <div class="app-badges">
              <span class="chip" :class="recGet(tpl, 'kind') === 'native' ? 'chip-native' : 'chip-docker'">
                {{ recGet(tpl, 'kind') === 'native' ? t('apps.kind_native') : t('apps.kind_docker') }}
              </span>
              <span
                v-if="recGet(tpl, 'source') === 'remote'"
                class="chip chip-remote"
                :title="t('catalog_remote.badge_title')"
              >{{ t('catalog_remote.badge') }}{{ finiteText(recGet(tpl, 'remote_version'), '') ? ` ${finiteText(recGet(tpl, 'remote_version'))}` : '' }}</span>
              <span v-if="recGet(tpl, 'featured')" class="chip chip-feat">{{ t('apps.featured') }}</span>
              <span v-if="recGet(tpl, 'installed')" class="chip chip-ok">{{ t('apps.installed') }}</span>
              <span v-if="recGet(tpl, 'running')" class="chip chip-ok">{{ t('common.running') }}</span>
            </div>
          </header>

          <div class="app-meta">
            <span class="cat-tag">{{ catLabel(recGet(tpl, 'category')) }}</span>
            <span v-for="tg in asArray(recGet(tpl, 'tags')).slice(0, 3)" :key="finiteText(tg)" class="tag">{{ finiteText(tg) }}</span>
          </div>

          <p class="app-desc">{{ finiteText(recGet(tpl, 'desc')) }}</p>

          <div v-if="asArray(recGet(tpl, 'ports')).length" class="app-ports mono">
            ports: {{ asArray(recGet(tpl, 'ports')).map(p => finiteText(p, '')).filter(Boolean).join(', ') }}
          </div>
          <div v-if="asArray(recGet(tpl, 'images')).length" class="app-images mono" :title="asArray(recGet(tpl, 'images')).map(im => finiteText(im, '')).filter(Boolean).join(', ')">
            {{ asArray(recGet(tpl, 'images')).map(im => finiteText(im, '')).filter(Boolean).slice(0, 2).join(', ') }}{{ asArray(recGet(tpl, 'images')).length > 2 ? '…' : '' }}
          </div>
          <div v-if="recGet(tpl, 'package')" class="app-ports mono">brew: {{ finiteText(recGet(tpl, 'package')) }}</div>
          <div v-if="catalogOpenUrl(tpl)" class="app-ports mono">{{ catalogOpenUrl(tpl) }}</div>

          <footer class="app-actions">
            <button
              v-if="!recGet(tpl, 'installed')"
              type="button"
              class="primary"
              :disabled="busy"
              @click="openInstall(tpl)"
            >
              {{ recGet(tpl, 'kind') === 'native' ? t('apps.deploy_native') : t('apps.deploy') }}
            </button>
            <template v-else>
              <button
                type="button"
                class="danger"
                :disabled="busy"
                @click="doUninstall(tpl)"
              >{{ t('apps.uninstall') }}</button>
              <button
                v-if="recGet(tpl, 'kind') === 'docker' || (recGet(tpl, 'kind') === 'native' && recGet(tpl, 'running') != null)"
                type="button"
                :disabled="busy"
                @click="goManage(tpl)"
              >{{ t('apps.manage') }}</button>
              <button
                v-if="recGet(tpl, 'path') && recGet(tpl, 'kind') !== 'native'"
                type="button"
                @click="openPath(tpl)"
              >{{ t('apps.open_stack') }}</button>
              <button
                v-if="catalogOpenUrl(tpl)"
                type="button"
                class="btn primary"
                :disabled="busy"
                @click="launchOpen(tpl)"
              >{{ t('apps.open_url') }}</button>
            </template>
            <button
              v-if="recGet(tpl, 'source') === 'remote'"
              type="button"
              :disabled="busy || remoteBusy"
              @click="restoreBuiltin(tpl)"
            >{{ t('catalog_remote.restore_builtin') }}</button>
          </footer>
        </article>
      </div>
    </template>

    <!-- Managed inventory: native + docker + launchd + vm -->
    <template v-else-if="tab === 'managed'">
      <div class="toolbar apps-toolbar">
        <input v-model="mq" type="text" class="search" :placeholder="t('apps.managed_search')"  :aria-label="t('apps.managed_search')"/>
        <!-- role=status: the count is the only feedback the search box and kind
             select give, and it changed silently for a screen reader. Same
             pattern as the Services filter count. -->
        <span class="meta-count" role="status">{{ finiteN(asArray(filteredManaged).length) }} / {{ finiteN(asArray(recGet(managed, 'items')).length) }}</span>
        <select v-model="mkind" class="cat-select" :aria-label="t('apps.filter_kind')">
          <option value="all">{{ t('apps.cat_all') }}</option>
          <option value="native">{{ t('apps.kind_native') }}</option>
          <option value="docker">{{ t('apps.kind_docker') }}</option>
          <option value="launchd">{{ t('apps.kind_launchd') }}</option>
          <option value="vm">{{ t('apps.kind_vm') }}</option>
        </select>
        <button type="button" class="primary" @click="loadManaged(true)" :disabled="loading">{{ t('common.refresh') }}</button>
        <button type="button" @click="tab = 'catalog'">{{ t('apps.browse_catalog') }}</button>
        <!-- role=status: the breakdown is Refresh's only answer and it changed
             silently for a screen reader — the same treatment the filter count
             beside it (and every sibling .meta-count) already carries. -->
        <span class="meta-count" role="status" v-if="recGet(managed, 'counts')">
          {{ finiteN(recGet(recGet(managed, 'counts'), 'total')) }} ·
          {{ t('apps.kind_native') }} {{ finiteN(recGet(recGet(managed, 'counts'), 'native')) }} ·
          Docker {{ finiteN(recGet(recGet(managed, 'counts'), 'docker')) }} ·
          {{ t('apps.kind_launchd') }} {{ finiteN(recGet(recGet(managed, 'counts'), 'launchd'), 0) }} ·
          VM {{ finiteN(recGet(recGet(managed, 'counts'), 'vm')) }} ·
          {{ t('common.running') }} {{ finiteN(recGet(recGet(managed, 'counts'), 'running')) }}
        </span>
      </div>

      <!-- This is the tab the page opens on, and the inventory walks launchd,
           docker and the VM list before answering. Without this the landing view
           stated "no managed apps" for the whole first request. -->
      <LoadFailure
        v-if="managedError"
        :detail="managedError"
        :retry="() => loadManaged(true)"
        :busy="loading"
      />
      <SkeletonLoader v-if="!managedLoaded" :cols="7" :rows="8" />
      <div v-else class="managed-table-wrap" tabindex="0" role="region" :aria-label="t('apps.tab_managed')">
        <table class="managed-table">
          <thead>
            <tr>
              <th>{{ t('common.name') }}</th>
              <th class="col-hide-m">{{ t('apps.col_kind') }}</th>
              <th>{{ t('common.status') }}</th>
              <th class="col-hide-m">{{ t('apps.col_ports') }}</th>
              <th class="col-hide-m">{{ t('apps.col_autostart') }}</th>
              <th class="col-hide-m">{{ t('apps.col_path') }}</th>
              <th>{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <!-- The row keeps its click shortcut, but not role="button"/tabindex:
                 it holds the autostart switch and the whole action button row, and
                 a control may not contain other controls (ARIA nested-interactive).
                 It also duplicated the tab stop the "Detail" button in the actions
                 cell already provides, which is the keyboard path to the same
                 openDetail(it). -->
            <tr v-for="it in asArray(filteredManaged)" :key="finiteText(recGet(it, 'id'))" @click="openDetail(it)">
              <td>
                <strong>{{ finiteText(recGet(it, 'name')) }}</strong>
                <div class="sub-line" v-if="recGet(it, 'status_text')">{{ finiteText(recGet(it, 'status_text')) }}</div>
                <div class="show-m sub-line">{{ kindLabel(recGet(it, 'kind')) }}</div>
                <div v-if="finiteText(recGet(it, 'ports_summary'), '') || asArray(recGet(it, 'ips')).map(n => finiteText(n, '')).filter(Boolean).join(', ')" class="show-m sub-line mono">{{ finiteText(recGet(it, 'ports_summary'), '') || asArray(recGet(it, 'ips')).map(n => finiteText(n, '')).filter(Boolean).join(', ') }}</div>
                <div class="show-m sub-line mono">{{ finiteText(recGet(it, 'path'), '') || finiteText(recGet(it, 'package'), '') || finiteText(recGet(it, 'backend'), '') }}</div>
                <div class="show-m" @click.stop>
                  <!-- Named after the app: a column of switches all announced as
                       "Autostart" cannot be told apart in a form-controls
                       listing — same fix as the Scheduler enable toggles. -->
                  <MacSwitch
                    v-if="recGet(it, 'autostart') != null || recGet(it, 'kind') === 'docker' || recGet(it, 'autostart_id')"
                    :checked="!!recGet(it, 'autostart')"
                    :disabled="busy || recGet(it, 'kind') === 'vm'"
                    :aria-label="t('apps.autostart_name', { name: finiteText(recGet(it, 'name'), '') || finiteText(recGet(it, 'id')) })"
                    :title="finiteText(recGet(it, 'autostart_detail'), '')"
                    @click.stop
                    @change="toggleManagedAutostart(it, $event)"
                  />
                </div>
              </td>
              <td class="col-hide-m">
                <span class="chip" :class="kindChip(recGet(it, 'kind'))">{{ kindLabel(recGet(it, 'kind')) }}</span>
              </td>
              <td>
                <span class="chip" :class="recGet(it, 'state') === 'ok' ? 'chip-ok' : (recGet(it, 'state') === 'warn' ? 'chip-feat' : 'chip-muted')">
                  {{ stateLabel(recGet(it, 'state')) }}
                </span>
              </td>
              <td class="mono ports-cell col-hide-m">{{ finiteText(recGet(it, 'ports_summary'), '') || asArray(recGet(it, 'ips')).map(n => finiteText(n, '')).filter(Boolean).join(', ') }}</td>
              <td class="col-hide-m" @click.stop>
                <MacSwitch
                  v-if="recGet(it, 'autostart') != null || recGet(it, 'kind') === 'docker' || recGet(it, 'autostart_id')"
                  :checked="!!recGet(it, 'autostart')"
                  :disabled="busy || recGet(it, 'kind') === 'vm'"
                  :aria-label="t('apps.autostart_name', { name: finiteText(recGet(it, 'name'), '') || finiteText(recGet(it, 'id')) })"
                  :title="finiteText(recGet(it, 'autostart_detail'), '')"
                  @click.stop
                  @change="toggleManagedAutostart(it, $event)"
                />
                <span v-else class="sub-line">—</span>
              </td>
              <td class="mono path-cell col-hide-m" :title="finiteText(recGet(it, 'path'), '') || finiteText(recGet(it, 'package'), '')">{{ finiteText(recGet(it, 'path'), '') || finiteText(recGet(it, 'package'), '') || finiteText(recGet(it, 'backend')) }}</td>
              <td class="actions-cell" @click.stop>
                <div class="act-row">
                  <!-- A native <button> activates on Enter/Space and sits in the
                       tab order by itself; the copied role/tabindex/keydown set
                       belongs on the non-button hotspots (Services problem chips),
                       not here, where it double-declared what the element is. -->
                  <button type="button" class="act-btn" @click="openDetail(it)">{{ t('apps.detail') }}</button>
                  <button v-if="canAct(it, 'start')" type="button" class="act-btn primary" :disabled="busy" @click="doManagedAction(it, 'start')">{{ t('apps.act_start') }}</button>
                  <button v-if="canAct(it, 'stop')" type="button" class="act-btn" :disabled="busy" @click="doManagedAction(it, 'stop')">{{ t('apps.act_stop') }}</button>
                  <button v-if="canAct(it, 'restart')" type="button" class="act-btn hide-m" :disabled="busy" @click="doManagedAction(it, 'restart')">{{ t('apps.act_restart') }}</button>
                  <button v-if="canAct(it, 'logs') || recGet(it, 'kind') === 'docker' || recGet(it, 'kind') === 'native' || recGet(it, 'kind') === 'launchd'" type="button" class="act-btn" @click="openManagedLogs(it)">{{ t('apps.logs') }}</button>
                  <button
                    v-if="openUrl(it)"
                    type="button"
                    class="act-btn primary"
                    :disabled="busy"
                    @click="launchOpen(it)"
                  >{{ t('apps.open_url') }}</button>
                  <button type="button" class="act-btn danger" :disabled="busy" @click="doManagedUninstall(it)">{{ t('apps.uninstall') }}</button>
                </div>
              </td>
            </tr>
            <!-- Same split: a kind/search filter that matches nothing must not
                 claim the host has no managed apps. -->
            <tr v-if="!asArray(filteredManaged).length && !managedError">
              <td colspan="7" class="empty-row">{{ asArray(recGet(managed, 'items')).length ? t('common.no_match') : t('apps.managed_empty') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>

    <!-- Autostart console -->
    <template v-else-if="tab === 'autostart'">
      <div class="toolbar apps-toolbar">
        <button type="button" class="primary" @click="loadAutostart(true)" :disabled="loading">{{ t('common.refresh') }}</button>
        <button type="button" :disabled="busy" @click="runAutostartNow">{{ t('apps.run_autostart_now') }}</button>
        <!-- role=status: these counts are Refresh's and Run-now's only answer
             and changed silently for a screen reader — same treatment as the
             managed-tab breakdown and every sibling .meta-count. -->
        <span class="meta-count" role="status" v-if="recGet(autostart, 'counts')">
          {{ t('apps.auto_on') }} {{ finiteN(recGet(recGet(autostart, 'counts'), 'autostart_on')) }} ·
          {{ t('apps.auto_off') }} {{ finiteN(recGet(recGet(autostart, 'counts'), 'autostart_off')) }} ·
          brew {{ finiteN(recGet(recGet(autostart, 'counts'), 'brew')) }} ·
          Docker {{ finiteN(recGet(recGet(autostart, 'counts'), 'docker')) }} ·
          LaunchAgent {{ finiteN(recGet(recGet(autostart, 'counts'), 'launchd')) }}
        </span>
      </div>
      <p class="hint-line">{{ t('apps.autostart_hint') }}</p>
      <LoadFailure v-if="autostartError" :detail="autostartError" :retry="() => loadAutostart(true)" :busy="loading" />
      <div v-else-if="!autostartLoaded" class="hint-line">{{ t('common.loading') }}</div>
      <template v-else>
      <div v-for="grp in asArray(autostartGroups)" :key="finiteText(grp)" class="auto-group">
        <h2 class="section-title">{{ finiteText(grp) }}</h2>
        <div class="managed-table-wrap" tabindex="0" role="region" :aria-label="finiteText(grp)" style="margin-bottom:14px">
          <table class="managed-table">
            <thead>
              <tr>
                <th>{{ t('common.name') }}</th>
                <th>{{ t('common.status') }}</th>
                <th>{{ t('apps.col_autostart') }}</th>
                <th class="col-hide-m">{{ t('apps.col_detail') }}</th>
                <th>{{ t('common.actions') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="it in asArray(autostartByGroup[grp])" :key="finiteText(recGet(it, 'id'))">
                <td>
                  <strong>{{ finiteText(recGet(it, 'name')) }}</strong>
                  <div class="sub-line mono" v-if="recGet(it, 'program')">{{ finiteText(recGet(it, 'program')) }}</div>
                  <div class="show-m sub-line mono">{{ finiteText(recGet(it, 'detail'), '') || finiteText(recGet(it, 'plist'), '') }}</div>
                  <div class="show-m sub-line">
                    {{ recGet(it, 'running') ? t('common.running') : t('common.stopped') }}{{ finiteText(recGet(it, 'policy'), '') ? ' · ' + finiteText(recGet(it, 'policy')) : '' }}
                  </div>
                </td>
                <td class="col-hide-m">
                  <span class="chip" :class="recGet(it, 'running') ? 'chip-ok' : 'chip-muted'">
                    {{ recGet(it, 'running') ? t('common.running') : t('common.stopped') }}
                  </span>
                  <span v-if="finiteText(recGet(it, 'policy'), '')" class="sub-line mono"> {{ finiteText(recGet(it, 'policy')) }}</span>
                </td>
                <td>
                  <MacSwitch
                    :checked="!!recGet(it, 'autostart')"
                    :disabled="busy"
                    :aria-label="t('apps.autostart_name', { name: finiteText(recGet(it, 'name'), '') || finiteText(recGet(it, 'id')) })"
                    @change="setAutostartItem(it, $event)"
                  />
                </td>
                <td class="mono path-cell col-hide-m" :title="finiteText(recGet(it, 'detail'), '') || finiteText(recGet(it, 'plist'))">{{ finiteText(recGet(it, 'detail'), '') || finiteText(recGet(it, 'plist')) }}</td>
                <td class="actions-cell">
                  <div class="act-row" v-if="recGet(it, 'kind') === 'docker'">
                    <select
                      class="policy-select"
                      :value="finiteText(recGet(it, 'policy'), '') || 'no'"
                      :disabled="busy"
                      :aria-label="t('apps.policy_name', { name: finiteText(recGet(it, 'name'), '') || finiteText(recGet(it, 'id')) })"
                      @change="setDockerPolicy(it, $event.target.value)"
                    >
                      <option value="no">no</option>
                      <option value="unless-stopped">unless-stopped</option>
                      <option value="always">always</option>
                      <option value="on-failure">on-failure</option>
                    </select>
                  </div>
                  <span v-else class="sub-line">{{ finiteText(recGet(it, 'kind')) }}</span>
                </td>
              </tr>
              <tr v-if="!asArray(autostartByGroup[grp]).length">
                <td colspan="5" class="empty-row">—</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
      </template>
    </template>

    <!-- Detail drawer -->
    <AppsDetailDrawer v-if="detail" />

    <!-- install modal -->
    <AppsInstallModal
      v-if="installTpl"
      :tpl="installTpl"
      :vars="installVars"
      :log="installLog"
      :url="installUrl"
      :creds="installCreds"
      :busy="busy"
      @close="installTpl = null"
      @install="doInstall"
      @set-var="setInstallVar"
    />

    <!-- remote catalog source config + update check -->
    <AppsRemoteModal
      v-if="remoteModal"
      v-model:url="remoteUrl"
      :info="remoteInfo"
      :error="remoteError"
      :result="remoteResult"
      :busy="remoteBusy"
      @close="remoteModal = false"
      @save="saveRemoteSource"
      @check="checkRemoteUpdates"
      @restore="restoreBuiltin"
    />

    <!-- closeJobLog, not `logOpen = false`: the job log polls every 1.5s and the
         interval was only cleared when a poll happened to observe running:false,
         so closing the modal left it running against the server indefinitely. -->
    <div ref="logPanel" v-if="logOpen" class="modal-bg" @click.self="closeJobLog" role="presentation">
      <div class="modal install-modal" role="dialog" aria-modal="true" aria-labelledby="apps-log-title">
        <div class="modal-head">
          <h3 id="apps-log-title" class="modal-title">📋 {{ finiteText(logTitle) }}</h3>
          <button type="button" @click="closeJobLog">{{ t('common.close') }}</button>
        </div>
        <pre class="install-log" role="log" aria-live="polite" tabindex="0">{{ finiteText(logText) }}</pre>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, defineAsyncComponent, inject, onMounted, onUnmounted, provide, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
  checkCatalogRemoteUpdates,
  createCloudflareTunnel,
  deleteAppCredential,
  getAppCredential,
  getAutostartApps,
  getCatalog,
  getCatalogRemote,
  getCloudflareStatus,
  getManagedAppDetail,
  getManagedAppLogs,
  getManagedApps,
  getStackJob,
  getStacks,
  installCatalog,
  manageApp,
  pollCloudflareLogin,
  restartCloudflare,
  restoreCatalogBuiltin,
  routeCloudflareDns,
  runAppAutostartNow,
  runStack,
  saveAppCredential,
  setAppAutostart,
  setCatalogRemoteSource,
  setDockerAutostartPolicy,
  startCloudflareLogin,
  startCloudflareToken,
  startCloudflareTunnel,
  stopCloudflare,
  uninstallCatalog,
} from '../api/client'
import { injectI18n } from '../i18n'
import { asArray, asRecord, asTrimmed, finiteN, finiteText, hrefText, jsonText, recGet } from '../lib/finite'
import { backendText } from '../lib/backendText'
import { useDismissable } from '../composables/useDismissable'
import SkeletonLoader from '../components/SkeletonLoader.vue'
import LoadFailure from '../components/LoadFailure.vue'
import MacSwitch from '../components/MacSwitch.vue'
import { remoteSummaryLine } from '../lib/catalogRemote'
import { startVisibleInterval } from '../lib/poll'
import { jobPollDelay, tabHidden } from '../lib/jobPoll'

// The detail drawer and the install and remote-catalog dialogs are not needed to
// show the Managed/Catalog/Autostart lists, so each loads the first time it opens.
const loadDetailDrawer = () => import('../components/AppsDetailDrawer.vue')
const AppsDetailDrawer = defineAsyncComponent(loadDetailDrawer)
const AppsInstallModal = defineAsyncComponent(() => import('../components/AppsInstallModal.vue'))
const AppsRemoteModal = defineAsyncComponent(() => import('../components/AppsRemoteModal.vue'))

const toast = inject('toast')
const { t } = injectI18n()

const tab = ref('managed')
const stacks = ref([])
const jobs = ref([])
const catalog = ref([])
const overview = ref({})
const categories = ref([{ id: 'all', label: t('common.all') }])
const router = useRouter()
const managed = ref({ items: [], counts: null })
const autostart = ref({ items: [], counts: null, groups: [] })
const autostartLoaded = ref(false)
const autostartError = ref('')
const detail = ref(null)
const mq = ref('')
const mkind = ref('all')
const loading = ref(false)
// Latched per data source, not derived from `loading`: the two tabs load
// independently, and reusing `loading` would blank a populated table whenever the
// other source refreshed.
const managedLoaded = ref(false)
const catalogLoaded = ref(false)
const managedError = ref('')
const catalogError = ref('')
const busy = ref(false)
const logOpen = ref(false)
const logPanel = ref(null)
const logTitle = ref('')
const logText = ref('')
const curJob = ref(null)
const installTpl = ref(null)
const installVars = ref({})
const installLog = ref('')
const installUrl = ref('')
//: Upstream first-run credentials of the just-installed template, if any.
const installCreds = ref('')
const credential = ref(null)
const credentialBusy = ref(false)
const credentialForm = ref({ username: '', password: '', confirm: '', url: '', notes: '' })
// Whether credentialForm reflects the stored record; gates Save. See loadCredential().
const credentialLoaded = ref(false)
const credentialError = ref('')
const showCredentialPassword = ref(false)
const q = ref('')
const cat = ref('all')
const onlyFeatured = ref(false)
const hideInstalled = ref(false)
// Remote template catalog source (admin: configure URL, pull updates, restore)
const remoteModal = ref(false)
const remoteInfo = ref(null)
const remoteError = ref('')
const remoteUrl = ref('')
const remoteBusy = ref(false)
const remoteResult = ref(null)
// Cloudflare Tunnel panel state
const cfStatus = ref({ logged_in: false, running: false, tunnels: [] })
const cfSelectedTunnel = ref('')
const cfNewName = ref('')
const cfToken = ref('')
const cfDnsHost = ref('')
const cfMsg = ref('')
const cfBusy = ref(false)
let timer = null
let jobTimer = null
let jobPollGeneration = 0
const refreshTimers = new Set()

function later(fn, ms) {
  const generation = appsDataGeneration
  const id = setTimeout(() => {
    refreshTimers.delete(id)
    if (generation !== appsDataGeneration) return
    fn()
  }, ms)
  refreshTimers.add(id)
}

function stopJobPolling() {
  jobPollGeneration += 1
  if (jobTimer) clearTimeout(jobTimer)
  jobTimer = null
}
let cfPollTimer = null
let cfPollGeneration = 0

const CAT_I18N = {
  all: 'apps.cat_all',
  featured: 'apps.cat_featured',
  native: 'apps.cat_native',
  docker: 'apps.cat_docker',
  network: 'apps.cat_network',
  remote: 'apps.cat_remote',
  media: 'apps.cat_media',
  download: 'apps.cat_download',
  files: 'apps.cat_files',
  security: 'apps.cat_security',
  dashboard: 'apps.cat_dashboard',
  monitor: 'apps.cat_monitor',
  ops: 'apps.cat_ops',
  dev: 'apps.cat_dev',
  data: 'apps.cat_data',
  iot: 'apps.cat_iot',
  productivity: 'apps.cat_productivity',
  notify: 'apps.cat_notify',
  backup: 'apps.cat_backup',
  other: 'apps.cat_other',
}

const jobMap = computed(() => {
  const m = {}
  for (const j of asArray(jobs.value)) {
    const stackId = recGet(j, 'stack_id')
    if (stackId) m[stackId] = recGet(j, 'job_id')
  }
  return m
})

function fieldText(value) {
  const text = finiteText(value, '')
  return typeof text === 'string' ? text : ''
}

const filteredManaged = computed(() => {
  let list = asArray(recGet(managed.value, 'items'))
  if (mkind.value !== 'all') list = list.filter((x) => recGet(x, 'kind') === mkind.value)
  const rawQ = mq.value
  const s = asTrimmed(rawQ).toLowerCase()
  if (s) {
    list = list.filter((x) => {
      return fieldText(recGet(x, 'name')).toLowerCase().includes(s)
        || fieldText(recGet(x, 'id')).toLowerCase().includes(s)
        || fieldText(recGet(x, 'path')).toLowerCase().includes(s)
        || fieldText(recGet(x, 'package')).toLowerCase().includes(s)
        || fieldText(recGet(x, 'ports_summary')).toLowerCase().includes(s)
    })
  }
  return list
})

const autostartGroups = computed(() => {
  const bag = asRecord(autostart.value)
  const g = asArray(recGet(bag, 'groups'))
  if (g.length) return g
  const set = new Set(asArray(recGet(bag, 'items')).map(i => recGet(i, 'group') || t('common.other')))
  return [...set]
})

const autostartByGroup = computed(() => {
  const m = {}
  for (const it of asArray(recGet(autostart.value, 'items'))) {
    const g = recGet(it, 'group') || t('common.other')
    ;(m[g] || (m[g] = [])).push(it)
  }
  return m
})

/**
 * The headline of a possibly multi-line backend message, for a toast.
 *
 * Install and uninstall failures can be several lines long -- a pkg-based cask
 * explains that Homebrew cannot be run as root and prints the command to run on
 * the Mac instead. That belongs in the install log, which is a <pre>; a toast
 * carrying it covers the page.
 */
function firstLine(message) {
  const text = asTrimmed(finiteText(message, ''))
  if (!text) return t('common.fail')
  return text.split('\n')[0]
}

function kindLabel(k) {
  if (k === 'native') return t('apps.kind_native')
  if (k === 'docker') return t('apps.kind_docker')
  if (k === 'launchd') return t('apps.kind_launchd')
  if (k === 'vm') return t('apps.kind_vm')
  return finiteText(k)
}
function kindChip(k) {
  if (k === 'native') return 'chip-native'
  if (k === 'docker') return 'chip-docker'
  if (k === 'launchd') return 'chip-launchd'
  return 'chip-feat'
}
function stateLabel(s) {
  if (s === 'ok') return t('common.running')
  if (s === 'stopped' || s === 'down') return t('common.stopped')
  if (s === 'warn') return t('common.warn')
  return finiteText(s)
}
/** Always allow common ops; never hide uninstall behind missing action flags */
function canAct(it, act) {
  if (!it) return false
  if (act === 'uninstall') return true
  const acts = asArray(recGet(it, 'actions'))
  if (acts.includes(act)) return true
  // fallbacks when backend omits flags
  const kind = recGet(it, 'kind')
  const state = recGet(it, 'state')
  if (act === 'logs' && (kind === 'docker' || kind === 'native' || kind === 'launchd')) return true
  if (act === 'start' && (state === 'down' || state === 'stopped')) return true
  if (act === 'stop' && state === 'ok' && kind !== 'native') return true
  if (act === 'restart' && it.state === 'ok') return true
  return false
}

function isScreenSharing(it) {
  if (!it) return false
  const rec = asRecord(it)
  const id = `${fieldText(rec.id)} ${fieldText(rec.source_id)}`
  const name = fieldText(rec.name).toLowerCase()
  return id.includes('screen-sharing')
    || name.includes('屏幕共享') // cjk-input: matches the service name macOS reports in a zh locale
    || name.includes('screen sharing')
    || fieldText(rec.url).startsWith('vnc://')
    || fieldText(rec.url_hint).startsWith('vnc://')
    || rec.open_protocol === 'vnc'
}

function browseHost() {
  return finiteText(window.location.hostname, '')
    || finiteText(recGet(managed.value, 'host_ip'), '')
    || 'localhost'
}

/** Prefer url field; fall back to first host port in ports_summary */
function openUrl(it) {
  if (!it) return ''
  // VNC / Screen Sharing: connect to the host you're browsing (panel host)
  if (isScreenSharing(it)) {
    return `vnc://${browseHost()}`
  }
  const rec = asRecord(it)
  const rawUrl = fieldText(rec.url) || fieldText(rec.url_hint)
  if (rawUrl) {
    const host = browseHost()
    return rawUrl.replaceAll('{{HOST}}', host).replaceAll('{{HOST_IP}}', host)
  }
  const ps = fieldText(rec.ports_summary)
  const m = ps.match(/(?:0\.0\.0\.0|127\.0\.0\.1|\[::\]):(\d+)->/) || ps.match(/^(\d{2,5})$/)
  if (m) {
    return `http://${browseHost()}:${m[1]}`
  }
  // native ports list like "8125"
  if (ps && /^\d{2,5}/.test(asTrimmed(ps))) {
    const port = asTrimmed(ps).split(/[,\s]/)[0]
    if (!['1883', '5432', '6379', '3306', '5900', '9100'].includes(port)) {
      return `http://${browseHost()}:${port}`
    }
  }
  return ''
}

/** Catalog/store open link: url_hint (resolved) or url_template with defaults */
function catalogOpenUrl(tpl) {
  if (!tpl) return ''
  if (isScreenSharing(tpl)) {
    const host = finiteText(window.location.hostname, '') || 'localhost'
    return `vnc://${host}`
  }
  const hinted = finiteText(recGet(tpl, 'url_hint'), '') || finiteText(recGet(tpl, 'url'), '')
  if (hinted) return hinted
  const ut = finiteText(recGet(tpl, 'url_template'), '')
  if (!ut) {
    // ports-only fallback for web-ish services
    const ports = asArray(recGet(tpl, 'ports'))
    for (const p of ports) {
      const ps = fieldText(p).split('/')[0]
      if (/^\d+$/.test(ps) && !['1883', '5432', '6379', '3306', '5900', '9100', '22000', '53'].includes(ps)) {
        const host = finiteText(window.location.hostname, '') || 'localhost'
        return `http://${host}:${ps}`
      }
    }
    return ''
  }
  const host = finiteText(window.location.hostname, '') || 'localhost'
  let out = ut.replaceAll('{{HOST_IP}}', host).replaceAll('{{HOST}}', host)
  const vars = asArray(recGet(tpl, 'vars'))
  for (const v of vars) {
    const name = recGet(v, 'name')
    const def = recGet(v, 'default')
    if (name && def != null && def !== '') {
      out = out.replaceAll(`{{${finiteText(name, '')}}}`, String(finiteText(def, '')))
    }
  }
  // leftover placeholders → not a usable URL
  if (out.includes('{{')) return ''
  return out
}

/**
 * Open WebUI or native client.
 * vnc:// must NOT use target=_blank — that often blocks Screen Sharing activation.
 * For screen-sharing also hit backend open (launches client on the hub Mac).
 */
async function launchOpen(it) {
  // hrefText: url / url_template come from container labels and catalog
  // templates; a javascript: or data: one must not reach window.open.
  const u = hrefText(openUrl(it) || catalogOpenUrl(it))
  if (!u) return
  // The trigger buttons are bound to `busy` but this never set it, so repeat
  // clicks fired concurrent manageApp(..., 'open') calls at the host.
  if (busy.value) return
  const generation = appsDataGeneration
  busy.value = true
  try {
    await launchOpenInner(it, u)
  } finally {
    if (stillOnApps(generation)) busy.value = false
  }
}

async function launchOpenInner(it, u) {
  const generation = appsDataGeneration
  const isProto = /^(vnc|ssh|rdp|smb|afp|vnc):\/\//i.test(u)

  if (isScreenSharing(it) || isProto) {
    // 1) Activate client on the machine running the browser
    try {
      const a = document.createElement('a')
      a.href = u
      // no target=_blank — required for custom URL schemes on macOS
      document.body.appendChild(a)
      a.click()
      a.remove()
    } catch {
      try { window.location.href = u } catch {}
    }
    // 2) Also ask hub Mac to open Screen Sharing (local panel / menubar)
    if (isScreenSharing(it)) {
      try {
        const id = (it.id && String(it.id).includes(':'))
          ? it.id
          : `native:${it.source_id || it.id || 'native-screen-sharing'}`
        const result = asRecord(await manageApp(id, 'open'))
        if (!stillOnApps(generation)) return
        if (result.ok) {
          toast(`✅ ${t('apps.open_url')} · ${result.url || u}`)
          return
        }
      } catch {
        if (!stillOnApps(generation)) return
      }
    }
    if (!stillOnApps(generation)) return
    toast(`→ ${u}`)
    return
  }
  if (!stillOnApps(generation)) return
  window.open(u, '_blank', 'noopener')
}
function goManage(tpl) {
  tab.value = 'managed'
  loadManaged(true)
  later(() => {
    const id = tpl.kind === 'native'
      ? `native:${tpl.id}`
      : `docker:${tpl.id}`
    const hit = asArray(recGet(managed.value, 'items')).find(x => recGet(x, 'id') === id || recGet(x, 'source_id') === tpl.id)
    if (hit) openDetail(hit)
  }, 400)
}

let managedGeneration = 0

async function loadManaged(force = false) {
  const generation = ++managedGeneration
  loading.value = true
  try {
    const payload = asRecord(await getManagedApps(force))
    if (generation !== managedGeneration) return
    managed.value = {
      ...payload,
      items: asArray(recGet(payload, 'items')),
      counts: payload.counts == null ? null : asRecord(payload.counts),
    }
    managedError.value = ''
  } catch (e) {
    if (generation !== managedGeneration) return false
    managedError.value = finiteText(e.message || String(e), '')
    // The 15s tick passes force=false, so background failures stay silent —
    // LoadFailure already marks the state on screen, and a toast per interval
    // while the panel is down is pure noise. Manual paths pass force=true.
    if (force) toast('❌ ' + finiteText(e.message))
    // The 15s tick returns this promise, so a dead server engages the
    // lib/poll.js failure backoff instead of being polled at full rate.
    return false
  } finally {
    if (generation === managedGeneration) {
      loading.value = false
      managedLoaded.value = true
    }
  }
}

function softText(j, fallbackKey = 'common.fail') {
  const rec = asRecord(j)
  const code = recGet(rec, 'code')
  if (code) {
    const key = `err.${code}`
    const translated = t(key, asRecord(recGet(rec, 'params')))
    if (translated !== key) return translated
  }
  return finiteText(msgText(rec), '') || t(fallbackKey)
}

// `message` in the page language when the result carries `message_key` + `params`.
const msgText = (rec) => backendText(t)(rec, 'message')

let appsDataGeneration = 0
let pageAlive = true

function stillOnApps(generation) {
  return pageAlive && generation === appsDataGeneration
}

async function loadAutostart(force = false) {
  const generation = appsDataGeneration
  loading.value = true
  try {
    const payload = asRecord(await getAutostartApps(force))
    if (generation !== appsDataGeneration) return
    autostart.value = {
      ...payload,
      items: asArray(recGet(payload, 'items')),
      groups: asArray(recGet(payload, 'groups')),
      counts: payload.counts == null ? null : asRecord(payload.counts),
    }
    autostartError.value = ''
  } catch (e) {
    if (generation !== appsDataGeneration) return
    autostartError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (generation === appsDataGeneration) {
      loading.value = false
      autostartLoaded.value = true
    }
  }
}

/** Resolves true only when the server accepted the change. */
async function setAutostartItem(it, enabled) {
  const key = enabled ? 'apps.confirm_autostart_on' : 'apps.confirm_autostart_off'
  if (!confirm(t(key, { name: finiteText(recGet(it, 'name')) }))) return false
  const generation = appsDataGeneration
  busy.value = true
  try {
    const result = asRecord(await setAppAutostart(it.id, enabled))
    if (!stillOnApps(generation)) return false
    const ok = result.ok !== false
    toast(ok ? `✅ ${enabled ? t('apps.auto_on') : t('apps.auto_off')} · ${finiteText(recGet(it, 'name'))}` : '❌ ' + softText(result))
    // Disjoint state (`autostart` vs `managed`) re-read after the same write.
    await Promise.all([loadAutostart(true), loadManaged(true)])
    return ok
  } catch (e) {
    if (!stillOnApps(generation)) return false
    toast('❌ ' + finiteText(e.message))
    return false
  } finally {
    if (stillOnApps(generation)) busy.value = false
  }
}

async function setDockerPolicy(it, policy) {
  if (!confirm(t('apps.confirm_docker_policy', { name: finiteText(recGet(it, 'name'), '') || finiteText(recGet(it, 'id')), policy: finiteText(policy) }))) return
  const name = fieldText(it.id).replace(/^docker-ctr:/, '').replace(/^docker:/, '')
  const generation = appsDataGeneration
  busy.value = true
  try {
    const result = asRecord(await setDockerAutostartPolicy(name, policy))
    if (!stillOnApps(generation)) return
    toast(result.ok ? `✅ restart=${finiteText(policy)}` : '❌ ' + softText(result))
    // Disjoint state (`autostart` vs `managed`) re-read after the same write.
    await Promise.all([loadAutostart(true), loadManaged(true)])
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) busy.value = false
  }
}

async function runAutostartNow() {
  if (!confirm(t('apps.confirm_run_autostart'))) return
  const generation = appsDataGeneration
  busy.value = true
  try {
    const result = asRecord(await runAppAutostartNow())
    if (!stillOnApps(generation)) return
    toast(result.ok ? '✅ ' + (finiteText(msgText(result), '') || t('common.ok')) : '❌ ' + softText(result))
    // This starts every autostart-enabled app, so the table it was launched from
    // is immediately out of date. Nothing reloaded it before: the 15s poll only
    // covers the Managed tab, so the Autostart rows kept their pre-run "stopped"
    // chips until the user switched tabs and back.
    await loadAutostart()
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) busy.value = false
  }
}

async function toggleManagedAutostart(it, enabled) {
  if (!it.autostart_id) {
    const key = enabled ? 'apps.confirm_autostart_on' : 'apps.confirm_autostart_off'
    if (!confirm(t(key, { name: finiteText(recGet(it, 'name')) }))) return
  }
  const generation = appsDataGeneration
  busy.value = true
  try {
    // Prefer dedicated autostart_id (brew:xxx) when present
    // The drawer's switch reads `detail`, which no list reload touches; this
    // path used to return before updating it, so the switch snapped back.
    if (it.autostart_id) {
      const ok = await setAutostartItem({ id: it.autostart_id, name: it.name }, enabled)
      if (ok && stillOnApps(generation) && detail.value?.id === it.id) {
        detail.value = { ...detail.value, autostart: enabled }
      }
      return
    }
    const result = asRecord(await manageApp(it.id, enabled ? 'autostart_on' : 'autostart_off'))
    if (!stillOnApps(generation)) return
    toast(result.ok !== false ? `✅ ${enabled ? t('apps.auto_on') : t('apps.auto_off')}` : '❌ ' + softText(result))
    await loadManaged(true)
    if (!stillOnApps(generation)) return
    if (detail.value?.id === it.id) {
      detail.value = { ...detail.value, autostart: enabled }
    }
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) busy.value = false
  }
}

let detailGeneration = 0
async function openDetail(it) {
  const generation = ++detailGeneration
  // Fetch the drawer's code while the app's detail is being read, not after it.
  loadDetailDrawer().catch(() => {})
  // `busy` is page-wide: a start/stop on another row may still be running.
  // Clearing it when this read lands re-enabled every action button mid-action.
  const wasBusy = busy.value
  busy.value = true
  try {
    const d = asRecord(await getManagedAppDetail(it.id))
    if (generation !== detailGeneration) return
    // merge list-level autostart flags
    d.autostart = it.autostart
    d.autostart_id = it.autostart_id
    detail.value = d
    await loadCredential(d, generation)
    if (generation !== detailGeneration) return
    if (d.source_id === 'native-cloudflared' || d.cloudflared) {
      await cfRefresh()
    }
  } catch (e) {
    if (generation !== detailGeneration) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    // closeDetail() bumps detailGeneration; a generation match would leave
    // the page stuck busy after the user closed the drawer mid-load.
    if (pageAlive && !wasBusy) busy.value = false
  }
}

function stopCfLoginPolling() {
  // Invalidating the generation also neutralizes a request that is already in
  // flight: its late response cannot update a closed drawer or schedule again.
  cfPollGeneration += 1
  if (cfPollTimer) clearTimeout(cfPollTimer)
  cfPollTimer = null
}

function closeDetail() {
  detailGeneration += 1
  detail.value = null
  credential.value = null
  credentialForm.value = { username: '', password: '', confirm: '', url: '', notes: '' }
  showCredentialPassword.value = false
  cfMsg.value = ''
  stopCfLoginPolling()
}

async function cfRefresh() {
  const generation = appsDataGeneration
  cfBusy.value = true
  try {
    const status = asRecord(await getCloudflareStatus())
    if (!stillOnApps(generation)) return
    cfStatus.value = { ...status, tunnels: asArray(recGet(status, 'tunnels')) }
    if (status.active_tunnel && !cfSelectedTunnel.value) {
      cfSelectedTunnel.value = status.active_tunnel
    }
    if (detail.value?.source_id === 'native-cloudflared') {
      detail.value = {
        ...detail.value,
        state: status.running ? 'ok' : 'down',
        cloudflared: status,
        autostart: !!status.plist,
      }
    }
  } catch (e) {
    if (!stillOnApps(generation)) return
    cfMsg.value = '❌ ' + finiteText(e.message)
  } finally {
    if (stillOnApps(generation)) cfBusy.value = false
  }
}

function startCfLoginPolling() {
  stopCfLoginPolling()
  const generation = cfPollGeneration
  let failures = 0

  const poll = async () => {
    cfPollTimer = null
    // No requests from a hidden tab; the loop stays armed so the sign-in is
    // noticed shortly after the operator comes back.
    if (tabHidden()) {
      if (generation === cfPollGeneration) cfPollTimer = setTimeout(poll, 2500)
      return
    }
    try {
      const pollResult = await pollCloudflareLogin()
      if (generation !== cfPollGeneration) return
      failures = 0
      if (pollResult.logged_in) {
        stopCfLoginPolling()
        toast('✅ ' + t('apps.cf_logged_in'))
        await cfRefresh()
        return
      }
    } catch (_) {
      /* Poll errors are intentionally nonfatal; back off while they last. */
      if (generation === cfPollGeneration) failures++
    }

    // setTimeout after await keeps at most one request in flight.
    if (generation === cfPollGeneration) {
      cfPollTimer = setTimeout(poll, jobPollDelay(2500, failures))
    }
  }

  cfPollTimer = setTimeout(poll, 2500)
}

async function cfLogin() {
  const generation = appsDataGeneration
  cfBusy.value = true
  cfMsg.value = ''
  try {
    const result = await startCloudflareLogin()
    if (!stillOnApps(generation)) return
    cfMsg.value = result.ok ? '✅ ' + (finiteText(msgText(result), '') || '') : '❌ ' + softText(result)
    if (result.login_url) {
      cfStatus.value = { ...cfStatus.value, login_url: result.login_url, login_pending: true }
      startCfLoginPolling()
    } else if (result.logged_in || result.already) {
      stopCfLoginPolling()
      await cfRefresh()
    }
  } catch (e) {
    if (!stillOnApps(generation)) return
    cfMsg.value = '❌ ' + finiteText(e.message)
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) cfBusy.value = false
  }
}

async function cfStartSelected() {
  if (!cfSelectedTunnel.value) return
  const generation = appsDataGeneration
  cfBusy.value = true
  cfMsg.value = ''
  try {
    const result = await startCloudflareTunnel(cfSelectedTunnel.value)
    if (!stillOnApps(generation)) return
    cfMsg.value = result.ok ? '✅ ' + (finiteText(msgText(result), '') || '') : '❌ ' + softText(result)
    toast(result.ok ? '✅ ' + t('apps.tunnel_started', { name: finiteText(cfSelectedTunnel.value) }) : '❌ ' + softText(result))
    // cfRefresh() writes `cfStatus`, loadManaged() writes `managed`; the tunnel
    // action above already committed, so neither read depends on the other.
    await Promise.all([cfRefresh(), loadManaged(true)])
  } catch (e) {
    if (!stillOnApps(generation)) return
    cfMsg.value = '❌ ' + finiteText(e.message)
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) cfBusy.value = false
  }
}

async function cfStartToken() {
  if (!cfToken.value) return
  const generation = appsDataGeneration
  cfBusy.value = true
  cfMsg.value = ''
  try {
    const result = await startCloudflareToken(cfToken.value, cfSelectedTunnel.value || 'token')
    if (!stillOnApps(generation)) return
    cfMsg.value = result.ok ? '✅ ' + (finiteText(msgText(result), '') || '') : '❌ ' + softText(result)
    toast(result.ok ? '✅ ' + t('apps.token_tunnel_started') : '❌ ' + softText(result))
    cfToken.value = ''
    // cfRefresh() writes `cfStatus`, loadManaged() writes `managed`; the tunnel
    // action above already committed, so neither read depends on the other.
    await Promise.all([cfRefresh(), loadManaged(true)])
  } catch (e) {
    if (!stillOnApps(generation)) return
    cfMsg.value = '❌ ' + finiteText(e.message)
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) cfBusy.value = false
  }
}

async function cfStop() {
  // Stopping the tunnel drops every externally published hostname. The panel's
  // own service stop is confirmed (Settings.vue), so this is too.
  if (!confirm(t('apps.cf_confirm_stop'))) return
  const generation = appsDataGeneration
  cfBusy.value = true
  try {
    const result = await stopCloudflare()
    if (!stillOnApps(generation)) return
    cfMsg.value = result.ok ? '✅ ' + (finiteText(msgText(result), '') || '') : '❌ ' + softText(result)
    toast(result.ok ? '✅ ' + t('apps.stopped') : '❌ ' + softText(result))
    // cfRefresh() writes `cfStatus`, loadManaged() writes `managed`; the tunnel
    // action above already committed, so neither read depends on the other.
    await Promise.all([cfRefresh(), loadManaged(true)])
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) cfBusy.value = false
  }
}

async function cfRestart() {
  const generation = appsDataGeneration
  cfBusy.value = true
  try {
    const result = await restartCloudflare()
    if (!stillOnApps(generation)) return
    cfMsg.value = result.ok ? '✅ ' + (finiteText(msgText(result), '') || '') : '❌ ' + softText(result)
    toast(result.ok ? '✅ ' + t('apps.restarted') : '❌ ' + softText(result))
    // cfRefresh() writes `cfStatus`, loadManaged() writes `managed`; the tunnel
    // action above already committed, so neither read depends on the other.
    await Promise.all([cfRefresh(), loadManaged(true)])
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) cfBusy.value = false
  }
}

async function cfCreate() {
  if (!cfNewName.value) return
  const generation = appsDataGeneration
  cfBusy.value = true
  try {
    const result = await createCloudflareTunnel(cfNewName.value)
    if (!stillOnApps(generation)) return
    cfMsg.value = result.ok ? '✅ ' + (finiteText(msgText(result), '') || '') : '❌ ' + softText(result)
    if (result.ok) {
      cfSelectedTunnel.value = cfNewName.value
      cfNewName.value = ''
    }
    await cfRefresh()
  } catch (e) {
    if (!stillOnApps(generation)) return
    cfMsg.value = '❌ ' + finiteText(e.message)
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) cfBusy.value = false
  }
}

async function cfRouteDns() {
  if (!cfSelectedTunnel.value || !cfDnsHost.value) return
  const generation = appsDataGeneration
  cfBusy.value = true
  try {
    const result = await routeCloudflareDns(cfSelectedTunnel.value, cfDnsHost.value)
    if (!stillOnApps(generation)) return
    cfMsg.value = result.ok ? '✅ ' + (finiteText(msgText(result), '') || '') : '❌ ' + softText(result)
    toast(result.ok ? '✅ ' + t('apps.dns_bound') : '❌ ' + softText(result))
  } catch (e) {
    if (!stillOnApps(generation)) return
    cfMsg.value = '❌ ' + finiteText(e.message)
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) cfBusy.value = false
  }
}

function generateCredentialPassword() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%_-'
  const bytes = new Uint8Array(20)
  crypto.getRandomValues(bytes)
  const value = Array.from(bytes, b => alphabet[b % alphabet.length]).join('')
  credentialForm.value.password = value
  credentialForm.value.confirm = value
  showCredentialPassword.value = true
}

function credentialDefaultUsername(app) {
  const id = `${app?.id || ''} ${app?.source_id || ''}`.toLowerCase()
  if (id.includes('filebrowser')) return 'admin'
  if (id.includes('teslamate')) return 'teslamate'
  return ''
}

async function loadCredential(app, generation = detailGeneration) {
  credentialLoaded.value = false
  credential.value = null
  credentialForm.value = {
    username: credentialDefaultUsername(app),
    password: '',
    confirm: '',
    url: openUrl(app) || '',
    notes: '',
  }
  try {
    const result = asRecord(await getAppCredential(app.id))
    if (generation !== detailGeneration) return
    credential.value = result
    credentialForm.value = {
      username: result.username || credentialDefaultUsername(app),
      password: '',
      confirm: '',
      url: result.url || openUrl(app) || '',
      notes: result.notes || '',
    }
    credentialLoaded.value = true
    credentialError.value = ''
  } catch (e) {
    if (generation !== detailGeneration) return
    // Latch the failure and block Save. The form is pre-seeded with a hardcoded
    // default username and empty notes, and saveCredential sends both, so saving
    // on top of a failed read replaced the stored username and wiped the notes.
    // A missing credential is not this case: the API returns 200 with an empty
    // record for an app that has none, so a rejection here is a real failure.
    credentialLoaded.value = false
    credentialError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  }
}

async function saveCredential(applyToService) {
  if (!credentialLoaded.value) {
    toast('❌ ' + t('apps.credential_load_failed'))
    return
  }
  const f = credentialForm.value
  if (!f.username) {
    toast('❌ ' + t('settings.username_required'))
    return
  }
  if (f.password.length < 8) {
    toast('❌ ' + t('apps.credential_password_length'))
    return
  }
  if (f.password !== f.confirm) {
    toast('❌ ' + t('auth.password_mismatch'))
    return
  }
  const generation = detailGeneration
  credentialBusy.value = true
  try {
    const result = asRecord(await saveAppCredential({
      service_id: detail.value.id,
      display_name: finiteText(detail.value.name, '') || finiteText(detail.value.id),
      username: f.username,
      password: f.password,
      url: f.url,
      notes: f.notes,
      apply_to_service: !!applyToService,
    }))
    if (generation !== detailGeneration || !pageAlive) return
    credential.value = asRecord(result.credential)
    credentialForm.value.password = ''
    credentialForm.value.confirm = ''
    showCredentialPassword.value = false
    toast('✅ ' + (finiteText(result.message, '') || t('apps.credential_saved')))
  } catch (e) {
    if (generation !== detailGeneration || !pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    // openDetail() / closeDetail() bump detailGeneration; a generation
    // match would leave Save stuck after switching the drawer.
    if (pageAlive) credentialBusy.value = false
  }
}

async function deleteCredential() {
  if (!confirm(t('apps.credential_delete_confirm'))) return
  const generation = detailGeneration
  credentialBusy.value = true
  try {
    const r = asRecord(await deleteAppCredential(detail.value.id))
    if (generation !== detailGeneration || !pageAlive) return
    await loadCredential(detail.value)
    if (generation !== detailGeneration || !pageAlive) return
    toast('✅ ' + t('apps.credential_deleted'))
  } catch (e) {
    if (generation !== detailGeneration || !pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (pageAlive) credentialBusy.value = false
  }
}

// Generation counter so overlapping opens cannot interleave. None of the three
// triggers were disabled and this had no in-flight guard, so two clicks resolved
// into the shared logText in whatever order the responses arrived -- leaving the
// modal titled for one app and showing another's log.
let managedLogGeneration = 0

async function openManagedLogs(it) {
  stopJobPolling()
  curJob.value = null
  const generation = ++managedLogGeneration
  logOpen.value = true
  logTitle.value = (finiteText(recGet(it, 'name'), '') || finiteText(recGet(it, 'id'))) + ' · logs'
  logText.value = t('common.loading')
  try {
    const result = asRecord(await getManagedAppLogs(it.id, 150))
    if (generation !== managedLogGeneration) return
    const logBody = typeof result.log === 'string' || typeof result.log === 'number'
      ? finiteText(result.log, '')
      : jsonText(result.log, '')
    logText.value = logBody || finiteText(result.message)
  } catch (e) {
    if (generation !== managedLogGeneration) return
    logText.value = finiteText(e.message, '')
  }
}

async function doManagedAction(it, action) {
  if (!it?.id) return
  if (['stop', 'restart', 'update'].includes(action)
    && !confirm(t('services.confirm_action', { name: finiteText(recGet(it, 'name'), '') || finiteText(recGet(it, 'id')), action: finiteText(action) }))) return
  const generation = appsDataGeneration
  busy.value = true
  try {
    const result = asRecord(await manageApp(it.id, action))
    if (!stillOnApps(generation)) return
    toast(result.ok !== false ? `✅ ${finiteText(action)}` : '❌ ' + softText(result))
    await loadManaged(true)
    if (!stillOnApps(generation)) return
    if (detail.value?.id === it.id) await openDetail(it)
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) busy.value = false
  }
}

async function doManagedUninstall(it) {
  if (!it?.id) return
  const confirmKey = it.kind === 'launchd'
    ? 'apps.confirm_uninstall_launchd'
    : 'apps.confirm_uninstall_managed'
  if (!confirm(t(confirmKey, { name: finiteText(recGet(it, 'name'), '') || finiteText(recGet(it, 'id')) }))) return
  const removeData = it.kind === 'docker'
    ? confirm(t('apps.confirm_remove_data'))
    : it.kind === 'launchd'
      ? confirm(t('apps.confirm_remove_launchd_data'))
      : false
  const generation = appsDataGeneration
  busy.value = true
  try {
    const result = asRecord(await manageApp(it.id, 'uninstall', removeData))
    if (!stillOnApps(generation)) return
    toast(result.ok !== false ? `✅ ${t('apps.uninstalled')}` : '❌ ' + softText(result))
    detail.value = null
    await Promise.all([loadManaged(true), loadCatalog()])
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) busy.value = false
  }
}

const quickCats = computed(() => {
  const prefer = ['all', 'native', 'docker', 'featured', 'network', 'remote', 'media', 'files', 'ops', 'monitor']
  const map = Object.fromEntries(asArray(categories.value).map((c) => {
    const rec = asRecord(c)
    return [recGet(rec, 'id'), rec]
  }))
  return prefer.map(id => map[id] || { id, label: id }).filter(Boolean)
})

const filtered = computed(() => {
  let list = asArray(catalog.value)
  if (cat.value === 'featured') list = list.filter((x) => recGet(x, 'featured'))
  else if (cat.value === 'native') list = list.filter((x) => recGet(x, 'kind') === 'native')
  else if (cat.value === 'docker') list = list.filter((x) => (recGet(x, 'kind') || 'docker') === 'docker')
  else if (cat.value && cat.value !== 'all') list = list.filter((x) => recGet(x, 'category') === cat.value)
  if (onlyFeatured.value) list = list.filter((x) => recGet(x, 'featured'))
  if (hideInstalled.value) list = list.filter((x) => !recGet(x, 'installed'))
  const rawQ = q.value
  const s = asTrimmed(rawQ).toLowerCase()
  if (s) {
    list = list.filter((x) => {
      return fieldText(recGet(x, 'name')).toLowerCase().includes(s)
        || fieldText(recGet(x, 'desc')).toLowerCase().includes(s)
        || fieldText(recGet(x, 'id')).toLowerCase().includes(s)
        || fieldText(recGet(x, 'package')).toLowerCase().includes(s)
        || asArray(recGet(x, 'tags')).some((tg) => fieldText(tg).toLowerCase().includes(s))
        || fieldText(recGet(x, 'category')).toLowerCase().includes(s)
        || fieldText(recGet(x, 'kind')).toLowerCase().includes(s)
    })
  }
  return list
})

function catLabel(id) {
  const key = CAT_I18N[id]
  if (key) {
    const tr = t(key)
    if (tr && tr !== key) return tr
  }
  const c = asArray(categories.value).find(x => recGet(x, 'id') === id)
  return finiteText(c?.label, '') || finiteText(id, '') || 'other'
}

function countLabel(id) {
  if (id === 'all') {
    const n = finiteN(recGet(overview.value, 'total'), null)
    return n != null ? ` (${n})` : ''
  }
  if (id === 'featured') {
    const n = asArray(catalog.value).filter(x => recGet(x, 'featured')).length
    return n ? ` (${n})` : ''
  }
  if (id === 'native') {
    const n = finiteN(recGet(overview.value, 'native_count'), null)
    return n != null ? ` (${n})` : ''
  }
  if (id === 'docker') {
    const n = finiteN(recGet(overview.value, 'docker_count'), null)
    return n != null ? ` (${n})` : ''
  }
  const n = finiteN(recGet(recGet(overview.value, 'counts'), id), null)
  return n ? ` (${n})` : ''
}

async function refresh(manual = false) {
  const generation = appsDataGeneration
  loading.value = true
  try {
    const d = asRecord(await getStacks())
    if (generation !== appsDataGeneration) return
    stacks.value = asArray(recGet(d, 'stacks'))
    jobs.value = asArray(recGet(d, 'jobs'))
  } catch (e) {
    if (generation !== appsDataGeneration) return
    // The job-completion poll calls this in the background (the server, not
    // the user, decides when a stack job ends); a failure there must not
    // toast over whatever the operator is doing. User-initiated reloads pass
    // `manual` and keep their feedback.
    if (manual) toast('❌ ' + finiteText(e.message))
  }
  if (generation === appsDataGeneration) loading.value = false
}

async function loadCatalog() {
  const generation = appsDataGeneration
  try {
    const d = asRecord(await getCatalog())
    if (generation !== appsDataGeneration) return
    catalog.value = asArray(recGet(d, 'templates'))
    overview.value = d
    const cats = asArray(recGet(d, 'categories'))
    if (cats.length) categories.value = cats
    catalogError.value = ''
  } catch (e) {
    if (generation !== appsDataGeneration) return
    catalogError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (generation === appsDataGeneration) catalogLoaded.value = true
  }
}

function setInstallVar(name, value) {
  installVars.value[name] = value
}

function openInstall(tpl) {
  installTpl.value = tpl
  installLog.value = ''
  installUrl.value = ''
  installCreds.value = ''
  const vars = {}
  for (const v of asArray(recGet(tpl, 'vars'))) {
    const rec = asRecord(v)
    if (recGet(rec, 'name')) vars[recGet(rec, 'name')] = recGet(rec, 'default') || ''
  }
  installVars.value = vars
}

// ── remote catalog source ────────────────────────────────────────────────────

function summaryLine(r) {
  return remoteSummaryLine(t, r)
}

async function loadRemote() {
  const generation = appsDataGeneration
  try {
    const next = asRecord(await getCatalogRemote())
    if (generation !== appsDataGeneration) return
    remoteInfo.value = next
    remoteError.value = ''
    remoteUrl.value = next?.url || ''
  } catch (e) {
    if (generation !== appsDataGeneration) return
    // Latched, not just toasted: with remoteInfo null the modal renders neither
    // the "not configured" line nor the overrides table, so after the toast
    // faded the failure was indistinguishable from an unconfigured source.
    remoteError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  }
}

function openRemoteModal() {
  remoteModal.value = true
  loadRemote()
}

async function saveRemoteSource() {
  const generation = appsDataGeneration
  remoteBusy.value = true
  try {
    const r = asRecord(await setCatalogRemoteSource(asTrimmed(remoteUrl.value)))
    if (!stillOnApps(generation)) return
    toast('✅ ' + t('catalog_remote.saved'))
    await loadRemote()
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) remoteBusy.value = false
  }
}

async function checkRemoteUpdates() {
  const generation = appsDataGeneration
  // Nothing configured yet: open the config dialog instead of a guaranteed 400.
  if (!remoteInfo.value) await loadRemote()
  if (!stillOnApps(generation)) return
  if (!remoteInfo.value?.configured) {
    openRemoteModal()
    return
  }
  remoteBusy.value = true
  try {
    const result = asRecord(await checkCatalogRemoteUpdates())
    if (!stillOnApps(generation)) return
    remoteResult.value = result
    toast('✅ ' + summaryLine(result))
    // The listing changed server-side; both the store grid and the override
    // table must reflect it.
    await Promise.all([loadCatalog(), loadRemote()])
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) remoteBusy.value = false
  }
}

async function restoreBuiltin(item) {
  if (!confirm(t('catalog_remote.restore_confirm', { id: finiteText(recGet(item, 'id')) }))) return
  const generation = appsDataGeneration
  remoteBusy.value = true
  try {
    await restoreCatalogBuiltin(item.id)
    if (!stillOnApps(generation)) return
    toast('✅ ' + t('catalog_remote.restored'))
    await Promise.all([loadCatalog(), loadRemote()])
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (stillOnApps(generation)) remoteBusy.value = false
  }
}

// "Open stack" sends the operator to the Compose page, which is this app's
// dedicated stack view. It used to set tab.value = 'stacks', but the template
// only branches on catalog / managed / autostart, so the button rendered a blank
// page. It deliberately does not reuse goManage(): the adjacent "Manage" button
// already does that, and the two are offered as distinct actions.
function openPath() {
  router.push('/compose')
}

async function doInstall() {
  if (!installTpl.value) return
  const isNative = installTpl.value.kind === 'native'
  const msg = isNative
    ? t('apps.confirm_native', { name: finiteText(recGet(installTpl.value, 'name')) })
    : t('apps.confirm_msg', { name: finiteText(recGet(installTpl.value, 'name')), id: finiteText(recGet(installTpl.value, 'id')) })
  if (!confirm(msg)) return
  const generation = appsDataGeneration
  busy.value = true
  installLog.value = isNative ? t('apps.deploying_native') : t('apps.deploying')
  installUrl.value = ''
  installCreds.value = ''
  try {
    const r = asRecord(await installCatalog(installTpl.value.id, installVars.value))
    if (!stillOnApps(generation)) return
    installLog.value = (recGet(r, 'ok') ? '✅ ' : '❌ ') + (finiteText(msgText(r), '') || '') + (finiteText(recGet(r, 'path'), '') ? `\n→ ${finiteText(recGet(r, 'path'))}` : '')
    if (finiteText(recGet(r, 'notes'), '')) installLog.value += `\n\n${finiteText(recGet(r, 'notes'))}`
    const url = finiteText(recGet(r, 'url'), '') || finiteText(recGet(r, 'url_hint'), '')
    if (url) installUrl.value = url
    // Surface the upstream default login only once something actually
    // deployed; the field also rides the listing, so fall back to it for
    // installs whose backend predates the response field.
    if (recGet(r, 'ok')) {
      installCreds.value = finiteText(recGet(r, 'first_run_credentials'), '') || finiteText(recGet(installTpl.value, 'first_run_credentials'), '')
    }
    // First line only in the toast. A failure message can be several lines --
    // a pkg-based cask, for instance, explains that brew cannot be elevated and
    // prints the command to run on the Mac instead. The full text is right there
    // in installLog; a five-line toast just hides the rest of the page.
    toast(recGet(r, 'ok') ? `✅ ${finiteText(recGet(installTpl.value, 'name'))}` : '❌ ' + firstLine(msgText(r)))
    if (recGet(r, 'ok')) {
      // Three independent re-reads after a successful install: catalog, managed
      // list and stacks. refresh() was already fire-and-forget here.
      await Promise.all([loadCatalog(), loadManaged(true), refresh(true)])
    }
  } catch (e) {
    if (!stillOnApps(generation)) return
    installLog.value = '❌ ' + e.message
    toast('❌ ' + finiteText(e.message))
  }
  if (stillOnApps(generation)) busy.value = false
}

async function doUninstall(tpl) {
  if (!tpl?.id) return
  const isNative = tpl.kind === 'native'
  if (!confirm(
    isNative
      ? t('apps.confirm_uninstall_native', { name: finiteText(recGet(tpl, 'name')) })
      : t('apps.confirm_uninstall', { name: finiteText(recGet(tpl, 'name')), id: finiteText(recGet(tpl, 'id')) })
  )) return

  // Docker: optional keep compose dir (default remove)
  let removeData = true
  if (!isNative) {
    removeData = confirm(t('apps.confirm_remove_data'))
  } else if (tpl.id === 'native-filebrowser') {
    removeData = confirm(t('apps.confirm_remove_data'))
  }

  const generation = appsDataGeneration
  busy.value = true
  try {
    const r = asRecord(await uninstallCatalog(tpl.id, { remove_data: removeData }))
    if (!stillOnApps(generation)) return
    toast(r.ok ? `✅ ${t('apps.uninstalled')} ${finiteText(recGet(tpl, 'name'))}` : '❌ ' + firstLine(msgText(r)))
    if (r.message && !r.ok) {
      // show detail in console-friendly toast only; full msg may be long
    }
    // loadManaged too: uninstalling from the catalog left the app still listed
    // under Managed until something else happened to refresh it, so the two
    // uninstall paths disagreed -- doManagedUninstall() already reloads it.
    await Promise.all([loadCatalog(), refresh(true), loadManaged(true)])
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  }
  if (stillOnApps(generation)) busy.value = false
}

async function run(s, action) {
  if (action === 'down' && !confirm(t('apps.confirm_down', { name: finiteText(recGet(s, 'name')) }))) return
  if (action === 'update' && !confirm(t('apps.confirm_update', { name: finiteText(recGet(s, 'name')) }))) return
  const generation = appsDataGeneration
  busy.value = true
  try {
    const r = asRecord(await runStack(recGet(s, 'id'), action))
    if (!stillOnApps(generation)) return
    toast('🚀 ' + (finiteText(recGet(r, 'message'), '') || t('common.ok')))
    if (recGet(r, 'job_id')) openJob(recGet(r, 'job_id'), recGet(s, 'name'))
    refresh(true)
  } catch (e) {
    if (!stillOnApps(generation)) return
    toast('❌ ' + finiteText(e.message))
  }
  if (stillOnApps(generation)) busy.value = false
}

function openJob(jobId, title) {
  stopJobPolling()
  managedLogGeneration += 1
  curJob.value = jobId
  logTitle.value = finiteText(title, '') || finiteText(jobId)
  logOpen.value = true
  logText.value = t('common.loading')
  const generation = jobPollGeneration
  let failures = 0
  const poll = async () => {
    jobTimer = null
    if (!curJob.value) return
    if (typeof document !== 'undefined' && document.hidden) {
      if (generation === jobPollGeneration) jobTimer = setTimeout(poll, 1500)
      return
    }
    try {
      const j = asRecord(await getStackJob(curJob.value))
      if (generation !== jobPollGeneration) return
      failures = 0
      logText.value = finiteText(recGet(j, 'log'), '') + (recGet(j, 'running') ? '\n⏳…' : '')
      if (!recGet(j, 'running')) {
        stopJobPolling()
        refresh()
        return
      }
    } catch (e) {
      if (generation !== jobPollGeneration) return
      failures++
      if (failures === 1) logText.value = asTrimmed(`${logText.value === t('common.loading') ? '' : logText.value || ''}\n⚠ ${finiteText(e.message || e)}`)
    }
    if (generation === jobPollGeneration) jobTimer = setTimeout(poll, jobPollDelay(1500, failures))
  }
  void poll()
}

function closeJobLog() {
  logOpen.value = false
  curJob.value = null
  managedLogGeneration += 1
  stopJobPolling()
}

function onPtrRefresh() {
  if (tab.value === 'managed') void loadManaged(true)
  else if (tab.value === 'autostart') void loadAutostart(true)
  else if (tab.value === 'catalog') void loadCatalog()
  else void refresh(true)
}

onMounted(() => {
  pageAlive = true
  window.addEventListener('ptr-refresh', onPtrRefresh)
  loadManaged()
  loadCatalog()
  // The first load counts as user-initiated: with no stacks fetched yet there
  // is no stale-but-usable list on screen, so the failure must say something.
  refresh(true)
  // startVisibleInterval also refreshes the moment the tab becomes visible
  // again, so returning to the page does not show up-to-15s-stale data.
  timer = startVisibleInterval(() => {
    if (tab.value === 'managed') return loadManaged(false)
  }, 15000)
})
onUnmounted(() => {
  pageAlive = false
  managedGeneration += 1
  appsDataGeneration += 1
  window.removeEventListener('ptr-refresh', onPtrRefresh)
  // closeDetail / closeJobLog bump their own generations.  Leave used to
  // invalidate only the list/catalog counters, so a late getManagedAppDetail
  // / saveAppCredential / getManagedAppLogs still wrote into the unmounted
  // drawer and log modal.
  closeDetail()
  closeJobLog()
  if (timer) timer()
  stopJobPolling()
  for (const id of refreshTimers) clearTimeout(id)
  refreshTimers.clear()
  // Stop the scheduled poll and invalidate any request already in flight so a
  // late response cannot update this unmounted page or schedule another poll.
  stopCfLoginPolling()
})


// Escape dismisses each dialog, focus returns to whatever opened it, and Tab
// cannot wander to the page behind the overlay. The job log is rendered here;
// the drawer and the two other dialogs are async components that call
// useDismissable themselves once they mount.
useDismissable(logOpen, closeJobLog, logPanel)

// State and handlers the detail drawer renders (see AppsDetailDrawer.vue).
provide('appsDrawer', {
  busy, canAct, cfBusy, cfCreate, cfDnsHost, cfLogin, cfMsg, cfNewName, cfRefresh,
  cfRestart, cfRouteDns, cfSelectedTunnel, cfStartSelected, cfStartToken, cfStatus,
  cfStop, cfToken, closeDetail, credential, credentialBusy, credentialError,
  credentialForm, credentialLoaded, deleteCredential, detail,
  doManagedAction, doManagedUninstall, generateCredentialPassword, kindChip, kindLabel,
  launchOpen, openManagedLogs, openUrl, saveCredential, showCredentialPassword,
  stateLabel, toggleManagedAutostart,
})
</script>

<style scoped>
.apps-page {
  color: var(--txt);
}

.hint-line {
  margin: 0 0 12px;
  color: var(--sub);
  font-size: 12px;
  line-height: 1.55;
}

.apps-toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 10px;
}

.apps-toolbar .search {
  min-width: 200px;
  flex: 1 1 200px;
  max-width: 320px;
}

.cat-select {
  min-width: 140px;
}

.chk {
  font-size: 12px;
  color: var(--sub);
  display: inline-flex;
  align-items: center;
  gap: 5px;
  white-space: nowrap;
  cursor: pointer;
  user-select: none;
}

.cat-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 0 0 14px;
}

/* Do NOT use global .pill (header status chips — light text on dark chrome) */

.cat-pill {
  font-size: 12px;
  padding: 6px 12px;
  border-radius: var(--radius-pill);
  border: 1px solid var(--line);
  background: var(--btn);
  color: var(--txt) !important;
  cursor: pointer;
  line-height: 1.3;
  white-space: nowrap;
  font-weight: 500;
  transition: border-color .12s, background .12s, box-shadow .12s;
}

.cat-pill:hover {
  border-color: var(--accent);
  filter: none;
  background: color-mix(in srgb, var(--accent) 10%, var(--btn));
  color: var(--txt) !important;
}

.cat-pill.active {
  border-color: var(--accent);
  background: color-mix(in srgb, var(--accent) 18%, var(--card));
  color: var(--txt) !important;
  font-weight: 700;
  box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--accent) 35%, transparent);
}

.app-card.native {
  border-color: color-mix(in srgb, var(--ok) 35%, var(--line));
}

/* Own grid — avoid global 220px clamp + nowrap .detail/.name */

.app-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(100%, 300px), 1fr));
  gap: 12px;
  align-items: stretch;
}

.app-card {
  display: flex;
  flex-direction: column;
  gap: 0;
  background: var(--card);
  color: var(--txt);
  border: 1px solid var(--line);
  border-radius: var(--radius, 8px);
  padding: 14px 14px 12px;
  min-width: 0;
  max-width: 100%;
  box-shadow: var(--card-shadow, none);
  overflow: hidden;
  transition: border-color .15s, box-shadow .15s, transform .1s;
}

.app-card:hover {
  border-color: color-mix(in srgb, var(--accent) 40%, var(--line));
  transform: translateY(-1px);
}

.app-card.featured {
  border-color: color-mix(in srgb, var(--accent) 45%, var(--line));
  box-shadow: 0 0 0 1px color-mix(in srgb, var(--accent) 18%, transparent);
}

.app-card.installed {
  opacity: 1;
}

.app-head {
  /* Stack title over badges so the name always gets the full card width.
     (Side-by-side let a 3–4 chip badge cluster squeeze long names into an
      ellipsis, e.g. "FileBrows er (nat…".) */
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 6px;
  margin-bottom: 8px;
}

.app-title {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  line-height: 1.35;
  color: var(--txt);
  min-width: 0;
  padding-top: 1px;
  /* Full width now → most names fit on one line; still clamp to 2 as a guard */
  white-space: normal;
  overflow-wrap: anywhere;
  word-break: break-word;
  display: -webkit-box;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
  line-clamp: 2;
  overflow: hidden;
}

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

.chip-remote {
  background: color-mix(in srgb, #8b5cf6 14%, var(--card));
  border-color: color-mix(in srgb, #8b5cf6 40%, var(--line));
  color: color-mix(in srgb, #8b5cf6 45%, var(--txt));
}

.chip-ok {
  background: color-mix(in srgb, var(--ok) 16%, var(--card));
  border-color: color-mix(in srgb, var(--ok) 40%, var(--line));
  color: var(--ok-text);
}

.chip-muted {
  background: var(--btn);
  border-color: var(--line);
  color: var(--sub);
}

.app-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-bottom: 8px;
}

.cat-tag {
  font-size: 11px;
  padding: 2px 7px;
  border-radius: var(--radius-sm);
  background: color-mix(in srgb, var(--accent) 16%, var(--card));
  color: var(--txt);
  border: 1px solid color-mix(in srgb, var(--accent) 30%, var(--line));
  font-weight: 600;
  line-height: 1.4;
}

.tag {
  font-size: 11px;
  padding: 2px 7px;
  border-radius: var(--radius-sm);
  background: var(--btn);
  color: var(--sub);
  border: 1px solid var(--line);
  line-height: 1.4;
}

.app-desc {
  margin: 0 0 8px;
  font-size: 13px;
  line-height: 1.5;
  color: var(--txt);
  opacity: 0.88;
  flex: 1 1 auto;
  min-height: 3.9em;
  max-height: 5.1em;
  white-space: normal;
  overflow-wrap: anywhere;
  word-break: break-word;
  display: -webkit-box;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 3;
  line-clamp: 3;
  overflow: hidden;
}

.app-ports,
.app-images {
  font-size: 11px;
  line-height: 1.4;
  color: var(--sub);
  margin: 0 0 4px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 100%;
}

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

.chip-inline {
  height: 28px;
  padding: 0 10px;
  font-size: 12px;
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

/* Size and colour come from the global .meta-count. */

.meta-count { white-space: nowrap; }

.managed-table-wrap {
  overflow: auto;
  border: 1px solid var(--line);
  border-radius: var(--radius, 8px);
  background: var(--card);
}

.managed-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

.managed-table th {
  text-align: left;
  padding: 10px 12px;
  background: var(--table-head);
  color: var(--sub);
  font-size: 11px;
  font-weight: 700;
  border-bottom: 1px solid var(--line);
  white-space: nowrap;
}

.managed-table td {
  padding: 10px 12px;
  border-bottom: 1px solid var(--line);
  vertical-align: top;
  color: var(--txt);
}

.managed-table tbody tr {
  cursor: pointer;
}

.managed-table tbody tr:hover {
  background: var(--table-hover);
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

.actions-cell {
  min-width: 220px;
  max-width: 340px;
}

.act-row {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  align-items: center;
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

.act-btn.danger {
  background: color-mix(in srgb, var(--down) 12%, var(--card));
  border-color: color-mix(in srgb, var(--down) 45%, var(--line));
  color: var(--down-text);
  font-weight: 700;
}

.act-btn.link {
  /* --accent-text, not the raw hover hue: as ink on --card the hover step is
     still 2.7-4.2:1 in most themes (styles.css sizes the tint per palette). */
  color: var(--accent-text);
}

.act-btn:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

.auto-group .section-title {
  margin: 8px 0 8px;
  font-size: 14px;
}

.policy-select {
  font-size: 11px;
  max-width: 140px;
}

.hint-line {
  margin: 0 0 12px;
  color: var(--sub);
  font-size: 12px;
  line-height: 1.5;
}

.empty-row {
  text-align: center;
  color: var(--sub);
  padding: 24px !important;
}

@media (max-width: 640px) {
  .act-row { flex-wrap: wrap; }
  .app-grid {
    grid-template-columns: 1fr;
  }
  .apps-toolbar .search { min-width: 0; flex: 1 1 140px; max-width: none; }
  .cat-select { min-width: 0; }
  .actions-cell { min-width: 0; max-width: none; }
  .managed-table th, .managed-table td { white-space: normal; overflow-wrap: anywhere; }
  .install-modal { max-width: 100%; }
}
</style>
