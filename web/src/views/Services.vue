<template>
  <div class="svc-page">
    <!-- No visible page title on this layout; see Dashboard.vue. -->
    <h1 class="sr-only">{{ t('services.title') }}</h1>
    <!-- Problems banner -->
    <div v-if="asArray(status?.problems).length" class="problems-bar">
      <strong>{{ t('services.problems') }}</strong>
      <!-- LEDs: warn vs down reached a sighted reader in colour alone, so
           hide the paint and spell the state — same treatment as the
           Containers rows and Dashboard cards. ledText reuses the state-chip
           words, so no new locale strings. -->
      <span v-for="p in asArray(status.problems).slice(0, 8)" :key="p.id" class="prob-chip" @click="openDetail(p)" tabindex="0" role="button" @keydown.enter.prevent="openDetail(p)" @keydown.space.prevent="openDetail(p)">
        <span class="led" :class="ledOf(p.state)" aria-hidden="true"></span>
        <span class="sr-only">{{ ledText(p.state) }}</span>
        {{ finiteText(p.name) }}
      </span>
      <button v-if="canManage" type="button" class="tiny primary" :disabled="busy || !downIds.length" @click="bulkAction(downIds, 'start')">
        {{ t('services.start_all_down') }}
      </button>
      <button v-if="canManage" type="button" class="tiny" :disabled="busy || !warnIds.length" @click="bulkAction(warnIds, 'restart')">
        {{ t('services.restart_all_warn') }}
      </button>
    </div>

    <!-- Quick links -->
    <div v-if="asArray(status?.links).length" class="quick-links">
      <a v-for="l in asArray(status.links)" :key="finiteText(l.url)" class="btn tiny" :href="hrefText(l.url)" target="_blank" rel="noopener">{{ finiteText(l.name) }}</a>
    </div>

    <!-- Toolbar: one row — refresh, filter, selects, then the compact toggle cluster -->
    <div class="toolbar svc-toolbar">
      <button class="primary" type="button" :disabled="loading" @click="refresh(true)">{{ t('common.refresh') }}</button>
      <input v-model="q" type="text" class="search" :placeholder="t('services.filter_ph')"  :aria-label="t('services.filter_ph')"/>
      <select v-model="kindF" class="cat-select" :aria-label="t('services.filter_kind')">
        <option value="">{{ t('services.kind_all') }}</option>
        <option v-for="k in asArray(kindOptions)" :key="k" :value="k">{{ kindLabel(k) }}</option>
      </select>
      <select v-model="groupF" class="cat-select" :aria-label="t('services.filter_group')">
        <option value="">{{ t('services.group_all') }}</option>
        <option v-for="g in asArray(groupOptions)" :key="g" :value="g">{{ displayGroup(g) }}</option>
      </select>
      <select v-model="sortBy" class="cat-select" :aria-label="t('common.sort_by')">
        <option value="group">{{ t('services.sort_group') }}</option>
        <option value="rss">{{ t('services.sort_rss') }}</option>
        <option value="cpu">{{ t('services.sort_cpu') }}</option>
        <option value="name">{{ t('services.sort_name') }}</option>
        <option value="state">{{ t('services.sort_state') }}</option>
        <option value="kind">{{ t('services.sort_kind') }}</option>
        <option value="port">{{ t('services.sort_port') }}</option>
      </select>
      <span class="toolbar-toggles">
        <label class="chk"><input type="checkbox" v-model="onlyBad" /> {{ t('services.only_bad') }}</label>
        <label class="chk"><input type="checkbox" v-model="dense" /> {{ t('services.dense') }}</label>
        <!-- role=status: the count is the only feedback the filter box and
             state chips give, and it changed silently for a screen reader. -->
        <span class="meta-count" role="status">{{ asArray(filtered).length }} / {{ asArray(flat).length }}</span>
      </span>
      <span class="meta svc-summary" v-if="status">
        {{ t('services.summary', {
          ok: finiteN(status.counts?.ok, 0),
          warn: finiteN(status.counts?.warn, 0),
          down: finiteN(status.counts?.down, 0),
          stopped: finiteN(status.counts?.stopped, 0),
          ts: finiteText(status.ts),
        }) }}
        · {{ finiteN(status.service_total, asArray(flat).length) }} {{ t('services.total_unit') }}
        <span v-if="!status.engine_up" class="warn-tag">{{ t('services.engine_down') }}</span>
      </span>
    </div>

    <!-- Compact Process Telemetry Overview (RSS distribution + Top-N consumers) -->
    <section v-if="loaded && asArray(flat).length && telemetryData" class="svc-telemetry-panel">
      <div class="svc-telemetry-head">
        <div class="svc-telemetry-kpis">
          <span class="svc-kpi-pill">
            <span class="svc-kpi-k">{{ t('services.managed_rss') }}</span>
            <strong class="mono">{{ formatMem(telemetryData.managed_rss_bytes) }}</strong>
          </span>
          <span class="svc-kpi-pill">
            <span class="svc-kpi-k">{{ t('services.managed_cpu') }}</span>
            <strong class="mono">{{ formatCpu(telemetryData.managed_cpu_pct) }}</strong>
          </span>
          <span class="svc-kpi-pill">
            <span class="svc-kpi-k">{{ t('services.active_pids') }}</span>
            <strong class="mono">{{ finiteN(telemetryData.active_pids, 0) }}</strong>
          </span>
        </div>
        <button type="button" class="tiny" :aria-expanded="String(overviewOpen)" @click="toggleOverview">
          {{ overviewOpen ? t('services.overview_hide') : t('services.overview_show') }}
        </button>
      </div>
      <div v-if="overviewOpen" class="svc-telemetry-body">
        <div class="svc-dist-col" v-if="groupMemoryBars.length">
          <div class="svc-sub-label">{{ t('services.group_dist') }}</div>
          <div class="svc-stacked-bar" role="presentation">
            <button
              v-for="seg in groupMemoryBars"
              :key="seg.group"
              type="button"
              class="plain-btn svc-stacked-seg"
              :class="{ active: groupF === seg.group, dimmed: groupF && groupF !== seg.group }"
              :style="{ flex: Math.max(seg.pct, 4), '--seg-color': seg.color }"
              :title="`${displayGroup(seg.group)} · ${formatMem(seg.rss_bytes)} (${seg.pct.toFixed(0)}%)`"
              :aria-label="`${displayGroup(seg.group)} ${formatMem(seg.rss_bytes)}`"
              :aria-pressed="groupF === seg.group"
              @click="groupF = groupF === seg.group ? '' : seg.group"
            ></button>
          </div>
          <div class="svc-dist-legend">
            <button
              v-for="seg in groupMemoryBars"
              :key="seg.group"
              type="button"
              class="plain-btn svc-legend-item"
              :class="{ active: groupF === seg.group }"
              :aria-pressed="groupF === seg.group"
              @click="groupF = groupF === seg.group ? '' : seg.group"
            >
              <span class="svc-legend-dot" :style="{ background: seg.color }" aria-hidden="true"></span>
              <span>{{ displayGroup(seg.group) }}</span>
              <span class="mono svc-legend-val">{{ formatMem(seg.rss_bytes) }}</span>
            </button>
          </div>
        </div>
        <div class="svc-top-col" v-if="topMemoryRows.length">
          <div class="svc-sub-label">{{ t('services.top_memory') }}</div>
          <div class="svc-top-list">
            <button
              v-for="item in topMemoryRows"
              :key="item.id"
              type="button"
              class="plain-btn svc-top-item"
              @click="openDetailById(item.id)"
            >
              <span class="svc-top-name">{{ finiteText(item.name) }}</span>
              <span class="svc-top-track" aria-hidden="true">
                <span class="svc-top-fill" :style="{ width: `${item.pct}%` }"></span>
              </span>
              <span class="mono svc-top-val">{{ formatMem(item.rss_bytes) }}</span>
            </button>
          </div>
        </div>
      </div>
    </section>

    <!-- Group quick-filter pills in logical backend groups_order -->
    <div v-if="groupPills.length > 1" class="group-pills">
      <button type="button" class="chip" :class="{ active: groupF === '' }" :aria-pressed="groupF === ''" @click="groupF = ''">
        {{ t('services.group_all') }}
      </button>
      <button
        v-for="gp in groupPills"
        :key="gp.group"
        type="button"
        class="chip"
        :class="{ active: groupF === gp.group }"
        :aria-pressed="groupF === gp.group"
        @click="groupF = groupF === gp.group ? '' : gp.group"
      >
        {{ displayGroup(gp.group) }}
        <span class="mono pill-meta">{{ gp.ok_count }}/{{ gp.total_count }}<template v-if="gp.rss_bytes > 0"> · {{ formatMem(gp.rss_bytes) }}</template></span>
      </button>
    </div>

    <!-- State chips: status shortcuts, kept as their own visual row -->
    <div class="state-chips">
      <button type="button" class="chip" :class="{ active: stateF === '' }" :aria-pressed="stateF === ''" @click="stateF = ''">
        {{ t('common.all') }} {{ asArray(flat).length }}
      </button>
      <button type="button" class="chip chip-ok" :class="{ active: stateF === 'ok' }" :aria-pressed="stateF === 'ok'" @click="stateF = stateF === 'ok' ? '' : 'ok'">
        {{ t('services.state_ok') }} {{ finiteN(status?.counts?.ok, 0) }}
      </button>
      <button type="button" class="chip chip-warn" :class="{ active: stateF === 'warn' }" :aria-pressed="stateF === 'warn'" @click="stateF = stateF === 'warn' ? '' : 'warn'">
        {{ t('services.state_warn') }} {{ finiteN(status?.counts?.warn, 0) }}
      </button>
      <button type="button" class="chip chip-down" :class="{ active: stateF === 'down' }" :aria-pressed="stateF === 'down'" @click="stateF = stateF === 'down' ? '' : 'down'">
        {{ t('services.state_down') }} {{ finiteN(status?.counts?.down, 0) }}
      </button>
      <button type="button" class="chip chip-muted" :class="{ active: stateF === 'stopped' }" :aria-pressed="stateF === 'stopped'" @click="stateF = stateF === 'stopped' ? '' : 'stopped'">
        {{ t('services.state_stopped') }} {{ finiteN(status?.counts?.stopped, 0) }}
      </button>
      <button v-if="Number(status?.counts?.paused) > 0 || stateF === 'paused'" type="button" class="chip chip-warn" :class="{ active: stateF === 'paused' }" :aria-pressed="stateF === 'paused'" @click="stateF = stateF === 'paused' ? '' : 'paused'">
        {{ t('services.state_paused') }} {{ finiteN(status?.counts?.paused, 0) }}
      </button>
    </div>

    <div v-if="canManage && reconcileItems.length" class="reconcile-banner">
      <div class="reconcile-head">
        <strong>{{ t('services.reconcile_title', { n: finiteN(reconcileItems.length) }) }}</strong>
        <button v-if="reconcileItems.length > 1" type="button" class="tiny primary" :disabled="busy" @click="applyReconcile({ apply_all: true, remove_old_container: false })">
          {{ t('services.reconcile_apply_all') }}
        </button>
      </div>
      <div v-for="item in reconcileItems" :key="finiteText(item.id)" class="reconcile-row">
        <span class="reconcile-msg">{{ finiteText(item.summary) }}</span>
        <div class="reconcile-ops">
          <button type="button" class="tiny primary" :disabled="busy" @click="applyReconcile({ old_id: item.old_id, new_id: item.new_id || undefined, remove_old_container: false })">
            {{ t('services.reconcile_apply') }}
          </button>
          <button v-if="item.container_exists" type="button" class="tiny danger" :disabled="busy" @click="applyReconcile({ old_id: item.old_id, new_id: item.new_id || undefined, remove_old_container: true })">
            {{ t('services.reconcile_apply_remove') }}
          </button>
        </div>
      </div>
    </div>

    <!-- First load: neither the dense table's empty row nor the card grid's
         placeholder can distinguish "not fetched" from "nothing installed", and
         the services scan shells out per launchd job, so that window is long
         enough to read. -->
    <LoadFailure v-if="loadError" :detail="loadError" :retry="() => refresh(true)" :busy="loading" />
    <SkeletonLoader v-if="!loaded" :variant="dense ? 'table' : 'cards'" :cols="10" :rows="8" />

    <!-- Dense table.  On a failed initial load with no rows yet, show the banner
         alone rather than headers above nothing. On 15s re-poll failures, keep
         stale rows visible under the banner (LoadFailure contract). -->
    <template v-else-if="dense">
      <div v-if="asArray(flat).length || !loadError" class="table-wrap">
        <table class="dense svc-table fit-m">
          <thead>
            <tr>
              <th v-if="canManage" scope="col" class="col-check"><input type="checkbox" :checked="allSelected" :aria-label="t('common.select_all')" @change="toggleSelectAll" /></th>
              <th scope="col" :aria-sort="ariaSort('state')">
                <button type="button" class="plain-btn th-sort" :aria-label="t('services.sort_state')" @click="toggleSort('state')">
                  <span class="sr-only">{{ t('common.status_led') }}</span>
                  <span class="sort-ind" aria-hidden="true">{{ sortArrow('state') }}</span>
                </button>
              </th>
              <th scope="col" :aria-sort="ariaSort('name')">
                <button type="button" class="plain-btn th-sort" @click="toggleSort('name')">
                  <span>{{ t('common.name') }}</span>
                  <span class="sort-ind" aria-hidden="true">{{ sortArrow('name') }}</span>
                </button>
              </th>
              <th scope="col" class="col-hide-m" :aria-sort="ariaSort('group')">
                <button type="button" class="plain-btn th-sort" @click="toggleSort('group')">
                  <span>{{ t('services.group') }}</span>
                  <span class="sort-ind" aria-hidden="true">{{ sortArrow('group') }}</span>
                </button>
              </th>
              <th scope="col" class="col-hide-m" :aria-sort="ariaSort('kind')">
                <button type="button" class="plain-btn th-sort" @click="toggleSort('kind')">
                  <span>{{ t('services.kind') }}</span>
                  <span class="sort-ind" aria-hidden="true">{{ sortArrow('kind') }}</span>
                </button>
              </th>
              <th scope="col" :aria-sort="ariaSort('port')">
                <button type="button" class="plain-btn th-sort" @click="toggleSort('port')">
                  <span>{{ t('services.port') }}</span>
                  <span class="sort-ind" aria-hidden="true">{{ sortArrow('port') }}</span>
                </button>
              </th>
              <th scope="col" class="col-hide-m" :aria-sort="ariaSort('rss')">
                <button type="button" class="plain-btn th-sort" @click="toggleSort('rss')">
                  <span>{{ t('services.col_rss') }}</span>
                  <span class="sort-ind" aria-hidden="true">{{ sortArrow('rss') }}</span>
                </button>
              </th>
              <th scope="col" class="col-hide-m" :aria-sort="ariaSort('cpu')">
                <button type="button" class="plain-btn th-sort" @click="toggleSort('cpu')">
                  <span>{{ t('services.col_cpu') }}</span>
                  <span class="sort-ind" aria-hidden="true">{{ sortArrow('cpu') }}</span>
                </button>
              </th>
              <th scope="col" class="col-hide-m">{{ t('services.detail') }}</th>
              <th scope="col">{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="s in asArray(filtered)"
              :key="s.id"
              :class="{ selected: selected.has(s.id), bad: s.state === 'down' || s.state === 'warn' }"
              @click="openDetail(s)" tabindex="0" @keydown.enter.prevent="openDetail(s)" @keydown.space.prevent="openDetail(s)"
            >
              <td v-if="canManage" class="col-check" @click.stop>
                <input type="checkbox" :checked="selected.has(s.id)" :aria-label="t('common.select_row_name', { name: finiteText(s.name, '') || finiteText(s.id) })" @change="toggleSelect(s.id)" />
              </td>
              <td>
                <span class="led" :class="ledOf(s.state)" aria-hidden="true"></span>
                <span class="sr-only">{{ ledText(s.state) }}</span>
              </td>
              <td>
                <strong>{{ finiteText(s.name) }}</strong>
                <span v-if="s.monitor_paused" class="badge warn">{{ t('services.badge_paused') }}</span>
                <span v-else-if="s.superseded_by" class="badge">{{ t('services.badge_superseded') }}</span>
                <span v-else-if="s.run_policy === 'disabled'" class="badge down">{{ t('services.badge_disabled') }}</span>
                <span v-else-if="s.migrated_from" class="badge ok">{{ t('services.badge_migrated') }}</span>
                <span v-else-if="s.run_policy === 'always'" class="badge ok">{{ t('services.badge_always') }}</span>
                <span v-if="signatureOf(s)" class="chip chip-sig chip-inline" :title="signatureOf(s).confidence === 'high' ? finiteText(signatureOf(s).name) : `${finiteText(signatureOf(s).name)}?`">
                  {{ signatureOf(s).confidence === 'high' ? finiteText(signatureOf(s).name) : `${finiteText(signatureOf(s).name)}?` }}
                </span>
                <div class="mono sub-id">{{ finiteText(s.id) }}</div>
                <div class="show-m sub">{{ displayGroup(s.group) }} · {{ kindLabel(s.kind) }}<template v-if="s.rss_bytes > 0"> · {{ formatMem(s.rss_bytes) }}</template></div>
                <div v-if="finiteText(s.detail, '')" class="show-m sub">{{ finiteText(s.detail) }}</div>
                <div v-if="s.probe?.summary" class="show-m sub probe-inline-pill" :class="{ degraded: s.probe.degraded }">{{ finiteText(s.probe.summary) }}</div>
              </td>
              <td class="col-hide-m">{{ displayGroup(s.group) }}</td>
              <td class="col-hide-m"><span class="badge kind-badge">{{ kindLabel(s.kind) }}</span></td>
              <td class="mono">{{ portOf(s) }}</td>
              <td class="col-hide-m rss-cell">
                <div class="rss-cell-inner">
                  <span class="mono">{{ formatMem(s.rss_bytes) }}</span>
                  <MicroSparkline v-if="asArray(s.rss_spark).length >= 2" :points="s.rss_spark" :width="44" :height="14" />
                </div>
              </td>
              <td class="mono col-hide-m cpu-cell">{{ formatCpu(s.cpu_pct) }}</td>
              <td class="detail-cell col-hide-m" :title="[finiteText(s.detail, ''), finiteText(s.probe?.summary, '')].filter(Boolean).join(' · ')">
                <div class="detail-line">{{ finiteText(s.detail) }}</div>
                <div v-if="s.probe?.summary" class="probe-inline-pill" :class="{ degraded: s.probe.degraded }">{{ finiteText(s.probe.summary) }}</div>
              </td>
              <td class="actions-cell" @click.stop>
                <ServiceActions :service="s" :busy="busy" variant="table" @act="onAction(s, $event)" @logs="openLogs(s)" @more="openDetail(s)" />
              </td>
            </tr>
            <tr v-if="!asArray(filtered).length && !loadError">
              <td :colspan="canManage ? 10 : 9" class="empty-row">{{ asArray(flat).length ? t('common.no_match') : t('services.empty') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="selected.size" class="bulk-bar">
        <span role="status">{{ t('services.selected_n', { n: selected.size }) }}</span>
        <button type="button" class="tiny primary" :disabled="busy" @click="bulkAction([...selected], 'start')">{{ t('services.act_start') }}</button>
        <button type="button" class="tiny" :disabled="busy" @click="bulkAction([...selected], 'restart')">{{ t('services.act_restart') }}</button>
        <button type="button" class="tiny danger" :disabled="busy" @click="bulkAction([...selected], 'stop')">{{ t('services.act_stop') }}</button>
        <button type="button" class="tiny" @click="selected = new Set()">{{ t('common.cancel') }}</button>
      </div>
    </template>

    <!-- Card grid by group -->
    <template v-else>
      <template v-for="g in asArray(filteredGroups)" :key="g.group">
        <h2 class="section-title">
          {{ displayGroup(g.group) }}
          <span class="meta-count">{{ g.ok_count }}/{{ asArray(g.services).length }}</span>
          <span v-if="g.rss_bytes > 0" class="meta-count mono">{{ formatMem(g.rss_bytes) }}</span>
        </h2>
        <div class="grid svc-grid">
          <article v-for="s in asArray(g.services)" :key="s.id" class="card svc-card" :class="s.state" @click="openDetail(s)">
            <div class="row">
              <span class="led" :class="ledOf(s.state)" aria-hidden="true"></span>
              <span class="sr-only">{{ ledText(s.state) }}</span>
              <span class="name" :title="finiteText(s.id)" tabindex="0" role="button" @keydown.enter.prevent="openDetail(s)" @keydown.space.prevent="openDetail(s)">{{ finiteText(s.name) }}</span>
              <span class="badge">{{ kindLabel(s.kind) }}</span>
              <span v-if="signatureOf(s)" class="chip chip-sig" :title="signatureOf(s).confidence === 'high' ? finiteText(signatureOf(s).name) : `${finiteText(signatureOf(s).name)}?`">
                {{ signatureOf(s).confidence === 'high' ? finiteText(signatureOf(s).name) : `${finiteText(signatureOf(s).name)}?` }}
              </span>
            </div>
            <div class="card-metrics" v-if="s.rss_bytes > 0 || s.cpu_pct != null">
              <span class="mono">{{ formatMem(s.rss_bytes) }}</span>
              <span v-if="s.cpu_pct != null" class="mono">CPU {{ formatCpu(s.cpu_pct) }}</span>
              <MicroSparkline v-if="asArray(s.rss_spark).length >= 2" :points="s.rss_spark" :width="52" :height="14" />
            </div>
            <div class="detail" :title="finiteText(s.detail)">{{ finiteText(s.detail) }}</div>
            <div v-if="s.probe?.summary" class="probe-inline-pill card-probe" :class="{ degraded: s.probe.degraded }" :title="finiteText(s.probe.summary)">{{ finiteText(s.probe.summary) }}</div>
            <ServiceActions :service="s" :busy="busy" variant="card" @act="onAction(s, $event)" @logs="openLogs(s)" @more="openDetail(s)" @click.stop />
          </article>
        </div>
      </template>
      <div v-if="!asArray(filtered).length && !loadError" class="placeholder">{{ asArray(flat).length ? t('common.no_match') : t('services.empty') }}</div>
    </template>

    <!-- Detail drawer -->
    <ServiceDetailDrawer
      v-if="detail"
      :service="detail"
      :busy="busy"
      :can-manage="canManage"
      :can-uninstall="canUninstall(detail)"
      :log="detailLog"
      :log-source="detailLogSource"
      @close="closeDrawer"
      @act="onAction(detail, $event)"
      @load-logs="loadDetailLogs"
      @adopt="adopt"
      @save-script="saveScript"
      @forget="forgetScript"
      @save-override="saveOverride"
      @update-policy="updatePolicy"
      @hide="hideService"
      @uninstall="openUninstall(detail)"
      @probe-toggle="toggleProbeSetting"
      @probe-command="runProbeCommand"
    />

    <!-- Logs modal (standalone) -->
    <ServiceLogsModal v-if="logModal" :entry="logModal" @close="logModal = null" @refresh="reloadLogModal" />

    <!-- Uninstall confirmation: spells out exactly what is removed vs kept -->
    <div ref="uninstallPanel" v-if="uninstallModal" class="modal-bg" @click.self="uninstallModal = null" role="presentation">
      <div class="modal uninstall-modal" role="dialog" aria-modal="true" aria-labelledby="svc-uninstall-title">
        <div class="drawer-head">
          <h2 id="svc-uninstall-title" class="drawer-title">{{ t('services.uninstall_title', { name: finiteText(uninstallModal.name) }) }}</h2>
          <button type="button" @click="uninstallModal = null">{{ t('common.close') }}</button>
        </div>
        <div class="mono sub-id" style="margin-bottom:10px">{{ finiteText(uninstallModal.plist) }}</div>
        <section class="uninstall-sec">
          <h3 class="danger-text">{{ t('services.uninstall_removes') }}</h3>
          <ul class="plain-list">
            <li>{{ t('services.uninstall_item_registration') }}</li>
            <li>{{ t('services.uninstall_item_plist') }}</li>
            <li>{{ t('services.uninstall_item_override') }}</li>
            <li v-if="uninstallModal.removeData">{{ t('services.uninstall_item_program') }}</li>
          </ul>
        </section>
        <section class="uninstall-sec">
          <h3>{{ t('services.uninstall_keeps') }}</h3>
          <ul class="plain-list">
            <li v-if="!uninstallModal.removeData">{{ t('services.uninstall_item_program') }}</li>
            <li v-if="!uninstallModal.removeData">{{ t('services.uninstall_item_config') }}</li>
            <li v-if="!uninstallModal.removeData">{{ t('services.uninstall_item_data') }}</li>
            <li>{{ t('services.uninstall_item_logs') }}</li>
          </ul>
        </section>
        <label v-if="uninstallModal.can_remove_data" class="chk" style="margin:10px 0;display:flex">
          <input v-model="uninstallModal.removeData" type="checkbox" />
          {{ t('services.uninstall_also_delete_tree') }}
        </label>
        <p v-if="uninstallModal.removeData && uninstallModal.remove_data_path" class="hint">
          {{ t('services.uninstall_tree_hint', { path: finiteText(uninstallModal.remove_data_path) }) }}
        </p>
        <p class="hint">{{ t('services.uninstall_reversible') }}</p>
        <div class="drawer-actions" style="margin-top:12px">
          <button type="button" class="danger" :disabled="busy" @click="confirmUninstall">{{ t('services.uninstall_confirm') }}</button>
          <button type="button" @click="uninstallModal = null">{{ t('common.cancel') }}</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, defineAsyncComponent, inject, onMounted, onUnmounted, ref, shallowRef } from 'vue'
import { startVisibleInterval } from '../lib/poll'
import {
  adoptService,
  bulkServiceAction,
  doAction,
  forgetServiceScript,
  getServiceDetail,
  getServiceLogs,
  getServices,
  getServiceUninstallPreview,
  reconcileServices,
  serviceProbeAction,
  setServiceHidden,
  uninstallService,
  updateServiceOverride,
  updateServicePolicy,
  updateServiceScript,
} from '../api/client'
import { injectI18n } from '../i18n'
import { groupI18nKey } from '../i18n/groupLabels'
import { authState } from '../lib/authState'
import { asArray, finiteN, finiteText, hrefText } from '../lib/finite'
import { canLogs, ledOf, portOf, serviceLabels, signatureOf } from '../lib/serviceActions'
import { backendText } from '../lib/backendText'
import { useDismissable } from '../composables/useDismissable'
import SkeletonLoader from '../components/SkeletonLoader.vue'
import LoadFailure from '../components/LoadFailure.vue'
import ServiceActions from '../components/ServiceActions.vue'
import MicroSparkline from '../components/MicroSparkline.vue'

const loadServiceDetailDrawer = () => import('../components/ServiceDetailDrawer.vue')
const ServiceDetailDrawer = defineAsyncComponent(loadServiceDetailDrawer)
const loadServiceLogsModal = () => import('../components/ServiceLogsModal.vue')
const ServiceLogsModal = defineAsyncComponent(loadServiceLogsModal)

const toast = inject('toast')
const { t } = injectI18n()
const rowText = backendText(t)
const { actLabel, kindLabel } = serviceLabels(t)

function displayGroup(name) {
  const key = groupI18nKey(name)
  return key ? t(key) : finiteText(name)
}

// Spelled-out twin of ledOf() for the LEDs (problems bar, table rows, cards):
// colour reaches a sighted reader and nobody else. Reuses the state-chip
// words, so no new locale strings (Dashboard/Containers pattern).
function ledText(state) {
  if (state === 'ok') return t('services.state_ok')
  if (state === 'warn') return t('services.state_warn')
  if (state === 'stopped') return t('services.state_stopped')
  return t('services.state_down')
}

// Members get a read-only page: mutating controls (bulk actions, hide,
// override editing) are admin-only and the backend refuses them anyway.
const canManage = computed(() => authState.canManage)

const status = shallowRef(null)
const busy = ref(false)
const loading = ref(false)
// Latched at the end of the first refresh, success or failure, so the skeleton
// never survives a settled load.
const loaded = ref(false)
const loadError = ref('')
// Phones get the card grid: a 560px-min table only sideways-scrolls the page.
const dense = ref(
  typeof window === 'undefined' || typeof window.matchMedia !== 'function'
    ? true
    : !window.matchMedia('(max-width: 640px)').matches,
)
const q = ref('')
const onlyBad = ref(false)
const kindF = ref('')
const groupF = ref('')
const stateF = ref('')
const sortBy = ref('group')
const sortDir = ref('asc')
const overviewOpen = ref(
  typeof window === 'undefined'
    ? true
    : window.localStorage?.getItem('sh.svc.overview') !== '0',
)
const textCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' })
const SEG_PALETTE = ['#3b82f6', '#10b981', '#f59e0b', '#8b5cf6', '#ef4444', '#06b6d4', '#64748b']

function toggleOverview() {
  overviewOpen.value = !overviewOpen.value
  try {
    window.localStorage?.setItem('sh.svc.overview', overviewOpen.value ? '1' : '0')
  } catch {
    // ignore storage errors
  }
}

function toggleSort(col) {
  if (sortBy.value === col) {
    sortDir.value = sortDir.value === 'asc' ? 'desc' : 'asc'
  } else {
    sortBy.value = col
    sortDir.value = (col === 'rss' || col === 'cpu') ? 'desc' : 'asc'
  }
}

function ariaSort(col) {
  if (sortBy.value !== col) return undefined
  return sortDir.value === 'desc' ? 'descending' : 'ascending'
}

function sortArrow(col) {
  if (sortBy.value !== col) return ''
  return sortDir.value === 'desc' ? '↓' : '↑'
}

function formatMem(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n <= 0) return '—'
  const mib = n / 1048576
  return mib >= 1024 ? `${(mib / 1024).toFixed(2)} GiB` : `${mib.toFixed(1)} MiB`
}

function formatCpu(pct) {
  const n = Number(pct)
  return Number.isFinite(n) ? `${n.toFixed(1)}%` : '—'
}

function openDetailById(id) {
  const target = flat.value.find(s => s.id === id)
  if (target) openDetail(target)
}
const selected = ref(new Set())
const detail = shallowRef(null)
const detailLog = shallowRef(null)
const detailLogSource = ref('')
const logModal = ref(null)
const uninstallModal = ref(null)
const uninstallPanel = ref(null)
let timer = null
const refreshTimers = new Set()
let pageAlive = true
let detailGeneration = 0
let logGeneration = 0

function later(fn, ms) {
  const id = setTimeout(() => {
    refreshTimers.delete(id)
    if (!pageAlive) return
    fn()
  }, ms)
  refreshTimers.add(id)
}

const flat = computed(() => {
  const list = []
  for (const g of asArray(status.value?.groups)) {
    for (const s of asArray(g.services)) list.push(s)
  }
  return list
})

const kindOptions = computed(() => {
  const set = new Set(asArray(flat.value).map(s => s.kind).filter(Boolean))
  return [...set].sort()
})

const groupOrderMap = computed(() => {
  const map = new Map()
  let idx = 0
  for (const g of asArray(status.value?.groups)) {
    if (g?.group && !map.has(g.group)) {
      map.set(g.group, idx)
      idx += 1
    }
  }
  return map
})

const groupPills = computed(() =>
  asArray(status.value?.groups)
    .filter(g => g?.group && asArray(g.services).length > 0)
    .map(g => {
      const svcs = asArray(g.services)
      const ok = g.ok_count != null ? Number(g.ok_count) : svcs.filter(s => s.state === 'ok').length
      const total = g.total_count != null ? Number(g.total_count) : svcs.length
      const rss = g.rss_bytes != null
        ? Number(g.rss_bytes)
        : svcs.reduce((acc, s) => acc + (Number(s.rss_bytes) || 0), 0)
      return { group: g.group, ok_count: ok, total_count: total, rss_bytes: rss }
    }),
)

const telemetryData = computed(() => {
  const tlm = status.value?.telemetry
  if (tlm && typeof tlm === 'object') return tlm
  return null
})

const groupMemoryBars = computed(() => {
  const raw = asArray(telemetryData.value?.group_memory)
    .filter(g => Number(g?.rss_bytes) > 0)
  const total = raw.reduce((acc, g) => acc + Number(g.rss_bytes || 0), 0)
  if (total <= 0) return []
  return raw.map((g, i) => ({
    group: g.group,
    rss_bytes: Number(g.rss_bytes),
    pct: (Number(g.rss_bytes) / total) * 100,
    color: SEG_PALETTE[i % SEG_PALETTE.length],
  }))
})

const topMemoryRows = computed(() => {
  const raw = asArray(telemetryData.value?.top_memory)
    .filter(r => Number(r?.rss_bytes) > 0)
    .slice(0, 5)
  const maxRss = raw.reduce((m, r) => Math.max(m, Number(r.rss_bytes) || 0), 0)
  if (maxRss <= 0) return []
  return raw.map(r => ({
    id: r.id,
    name: r.name || r.id,
    rss_bytes: Number(r.rss_bytes),
    pct: Math.max(4, Math.round((Number(r.rss_bytes) / maxRss) * 100)),
  }))
})

const groupOptions = computed(() => {
  const ord = groupOrderMap.value
  const set = new Set(asArray(flat.value).map(s => s.group).filter(Boolean))
  return [...set].sort((a, b) => {
    const ia = ord.has(a) ? ord.get(a) : 999
    const ib = ord.has(b) ? ord.get(b) : 999
    return ia - ib || textCollator.compare(a, b)
  })
})

const downIds = computed(() => asArray(flat.value).filter(s => s.state === 'down').map(s => s.id))
const warnIds = computed(() => asArray(flat.value).filter(s => s.state === 'warn').map(s => s.id))
const reconcileItems = computed(() => asArray(status.value?.reconcile?.items))

const stateRank = { down: 0, warn: 1, stopped: 2, ok: 3, unknown: 4 }

const filtered = computed(() => {
  let list = asArray(flat.value)
  if (onlyBad.value) list = list.filter(s => s.state !== 'ok' && s.state !== 'stopped')
  if (stateF.value === 'paused') list = list.filter(s => s.monitor_paused === true)
  else if (stateF.value) list = list.filter(s => s.state === stateF.value)
  if (kindF.value) list = list.filter(s => s.kind === kindF.value)
  if (groupF.value) list = list.filter(s => s.group === groupF.value)
  const qq = q.value.trim().toLowerCase()
  if (qq) {
    list = list.filter(s =>
      (s.name || '').toLowerCase().includes(qq)
      || (s.id || '').toLowerCase().includes(qq)
      || (s.group || '').toLowerCase().includes(qq)
      || displayGroup(s.group).toLowerCase().includes(qq)
      || (s.kind || '').toLowerCase().includes(qq)
      || (s.detail || '').toLowerCase().includes(qq)
      || String(s.port || '').includes(qq)
      || (s.url || '').toLowerCase().includes(qq)
      || (signatureOf(s)?.name || '').toLowerCase().includes(qq)
      || (signatureOf(s)?.category || '').toLowerCase().includes(qq)
      || String(rowText(signatureOf(s), 'category') || '').toLowerCase().includes(qq)
    )
  }
  const sb = sortBy.value
  const dir = sortDir.value === 'desc' ? -1 : 1
  const ord = groupOrderMap.value
  list = [...list].sort((a, b) => {
    let cmp = 0
    if (sb === 'rss') {
      cmp = (Number(a.rss_bytes) || 0) - (Number(b.rss_bytes) || 0)
    } else if (sb === 'cpu') {
      cmp = (Number(a.cpu_pct) || 0) - (Number(b.cpu_pct) || 0)
    } else if (sb === 'port') {
      const pa = Number(a.port || a.ports?.[0] || 0)
      const pb = Number(b.port || b.ports?.[0] || 0)
      cmp = pa - pb
    } else if (sb === 'state') {
      cmp = (stateRank[a.state] ?? 9) - (stateRank[b.state] ?? 9)
    } else if (sb === 'name') {
      cmp = textCollator.compare(a.name || '', b.name || '')
    } else if (sb === 'kind') {
      cmp = textCollator.compare(a.kind || '', b.kind || '')
    } else {
      const ia = ord.has(a.group) ? ord.get(a.group) : 999
      const ib = ord.has(b.group) ? ord.get(b.group) : 999
      cmp = (ia - ib) || textCollator.compare(a.group || '', b.group || '')
    }
    return (cmp * dir) || textCollator.compare(a.name || '', b.name || '')
  })
  return list
})

const filteredGroups = computed(() => {
  const map = new Map()
  for (const s of asArray(filtered.value)) {
    const g = s.group || t('services.other_group')
    if (!map.has(g)) map.set(g, [])
    map.get(g).push(s)
  }
  return [...map.entries()].map(([group, services]) => ({
    group,
    services,
    ok_count: services.filter(s => s.state === 'ok').length,
    rss_bytes: services.reduce((acc, s) => acc + (Number(s.rss_bytes) || 0), 0),
  }))
})

const allSelected = computed(() => asArray(filtered.value).length > 0 && asArray(filtered.value).every(s => selected.value.has(s.id)))

function toggleSelect(id) {
  const n = new Set(selected.value)
  if (n.has(id)) n.delete(id)
  else n.add(id)
  selected.value = n
}

function toggleSelectAll(e) {
  if (e.target.checked) selected.value = new Set(asArray(filtered.value).map(s => s.id))
  else selected.value = new Set()
}

// The 15s poll and a forced read (Refresh, the re-read after an action) can
// overlap. A reply is dropped when a request issued after it has already
// landed, so a slow pre-action poll cannot put the old state back; a forced
// reply is still taken over a later poll's, which answers from the cache the
// forced rebuild had not replaced yet.
let refreshSeq = 0
let appliedSeq = 0
let appliedForcedSeq = 0
let refreshesInFlight = 0

async function refresh(force = false) {
  const seq = ++refreshSeq
  refreshesInFlight += 1
  loading.value = true
  try {
    const next = await getServices(force)
    if (!pageAlive) return
    if (seq < appliedSeq && !(force && seq > appliedForcedSeq)) return
    appliedSeq = Math.max(appliedSeq, seq)
    if (force) appliedForcedSeq = seq
    status.value = next
    loadError.value = ''
  } catch (e) {
    if (!pageAlive) return false
    if (seq < appliedSeq) return false
    loadError.value = finiteText(e.message || String(e), '')
    // The 15s tick passes force=false, so background failures stay silent —
    // LoadFailure already marks the state on screen, and a toast per interval
    // while the panel is down is pure noise. Manual paths pass force=true.
    if (force) toast('❌ ' + finiteText(e.message || e))
    // Tell the 15s poller the tick failed so lib/poll.js backs off while the
    // server stays unreachable.
    return false
  } finally {
    refreshesInFlight -= 1
    if (pageAlive) {
      // Cleared by the last reply, not the first: a poll landing during a
      // forced read re-enabled Refresh while that read was still running.
      loading.value = refreshesInFlight > 0
      loaded.value = true
    }
  }
}

async function onAction(svc, action) {
  // restart included: it interrupts a running service, which is the same class of
  // disruption as stop and deserves the same prompt.
  if (['stop', 'remove', 'kill', 'restart'].includes(action) && !confirm(t('services.confirm_action', { name: finiteText(svc.name), action: actLabel(action) }))) return
  busy.value = true
  toast(t('services.running_action', { name: finiteText(svc.name), action: actLabel(action) }))
  try {
    const r = await doAction(svc.id, action)
    if (!pageAlive) return
    toast(r.ok ? `✅ ${finiteText(svc.name)}` : `❌ ${finiteText(r.message, '').slice(0, 90)}`)
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  } finally {
    if (pageAlive) busy.value = false
    later(() => refresh(true), 1000)
    const id = svc.id
    later(() => {
      if (detail.value?.id === id) openDetail(svc, true)
    }, 1200)
  }
}

async function bulkAction(ids, action) {
  if (!ids.length) return
  // Confirm anything that interrupts running services, not just stop. "Restart
  // all warn" and the bulk-bar Restart both hit every selected service at once,
  // which is a wider blast radius than a single stop.
  if (['stop', 'restart'].includes(action)
    && !confirm(t('services.confirm_bulk', { n: ids.length, action: actLabel(action) }))) return
  busy.value = true
  toast(t('services.bulk_running', { n: ids.length, action: actLabel(action) }))
  try {
    const result = await bulkServiceAction(ids, action)
    if (!pageAlive) return
    toast(result.ok ? `✅ ${finiteN(result.ok_count, 0)}` : `⚠ ok ${finiteN(result.ok_count, 0)} / fail ${finiteN(result.fail_count, 0)}`)
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  } finally {
    if (pageAlive) {
      busy.value = false
      selected.value = new Set()
    }
    later(() => refresh(true), 1200)
  }
}

async function openDetail(svc, silent = false) {
  loadServiceDetailDrawer().catch(() => {})
  const generation = ++detailGeneration
  if (!silent) detailLog.value = null
  try {
    const next = await getServiceDetail(svc.id)
    if (generation !== detailGeneration || !pageAlive) return
    detail.value = next
  } catch (e) {
    if (generation !== detailGeneration || !pageAlive) return
    if (e.status === 404) {
      detail.value = { ...svc, can_logs: canLogs(svc), can_edit: true }
    } else {
      toast('❌ ' + finiteText(e.message || e))
    }
  }
}

// ── Uninstall ────────────────────────────────────────────────────────────────
// Only launch agents can be uninstalled.  The backend enforces this too (and
// refuses the panel's own agents), but hiding the button avoids offering an
// action that is guaranteed to fail.
function canUninstall(s) {
  return Boolean(authState.canManage && s && s.kind === 'launchd' && s.id)
}

async function openUninstall(svc) {
  busy.value = true
  try {
    const preview = await getServiceUninstallPreview(svc.id)
    if (!pageAlive) return
    uninstallModal.value = {
      id: svc.id,
      name: finiteText(svc.name, '') || finiteText(svc.id),
      plist: preview.plist,
      can_remove_data: Boolean(preview.can_remove_data),
      remove_data_path: preview.remove_data_path || '',
      removeData: false,
    }
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  }
  if (pageAlive) busy.value = false
}

async function confirmUninstall() {
  const target = uninstallModal.value
  if (!target) return
  busy.value = true
  toast(t('services.uninstall_running', { name: finiteText(target.name) }))
  try {
    const r = await uninstallService(target.id, { remove_data: Boolean(target.removeData) })
    if (!pageAlive) return
    const backup = String(finiteText(r.backup, '')).split('/').pop()
    toast(t('services.uninstall_done', { name: finiteText(target.name), backup: finiteText(backup) }))
    uninstallModal.value = null
    closeDrawer()
    await refresh(true)
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  }
  if (pageAlive) busy.value = false
}

function closeDrawer() {
  detailGeneration += 1
  detail.value = null
  detailLog.value = null
}

async function adopt(body) {
  if (!detail.value?.can_adopt) return
  busy.value = true
  try {
    const r = await adoptService(detail.value.id, body)
    if (!pageAlive) return
    toast(`✅ ${t('services.adopt_done', { name: finiteText(r.entry?.name, '') || finiteText(r.id) })}`)
    closeDrawer()
    await refresh(true)
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  } finally {
    if (pageAlive) busy.value = false
  }
}

async function saveScript(body) {
  if (!detail.value?.can_edit_script) return
  busy.value = true
  try {
    const saved = detail.value
    await updateServiceScript(saved.id, body)
    if (!pageAlive) return
    toast(`✅ ${t('common.save')}`)
    await Promise.all([refresh(true), openDetail(saved, true)])
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  } finally {
    if (pageAlive) busy.value = false
  }
}

async function forgetScript() {
  if (!detail.value?.can_forget) return
  if (!confirm(t('services.confirm_forget', { name: finiteText(detail.value.name) }))) return
  busy.value = true
  try {
    await forgetServiceScript(detail.value.id)
    if (!pageAlive) return
    toast(`✅ ${t('services.forgotten')}`)
    closeDrawer()
    await refresh(true)
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  } finally {
    if (pageAlive) busy.value = false
  }
}

async function saveOverride(body) {
  if (!detail.value) return
  busy.value = true
  try {
    const saved = detail.value
    await updateServiceOverride(saved.id, body)
    if (!pageAlive) return
    toast(`✅ ${t('common.save')}`)
    // Both re-reads observe the same just-written override and neither feeds the
    // other: refresh() rewrites the list, openDetail() rewrites the drawer. Run
    // them together so saving costs one full service scan, not a scan followed
    // by a detail fetch. `saved` is captured because the drawer may be closed by
    // the time these resolve.
    await Promise.all([refresh(true), openDetail(saved, true)])
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  } finally {
    if (pageAlive) busy.value = false
  }
}

async function updatePolicy(patch) {
  if (!detail.value) return
  busy.value = true
  try {
    const saved = detail.value
    const res = await updateServicePolicy(saved.id, patch)
    if (!pageAlive) return
    if (res?.runtime_warning) {
      toast(`⚠ ${finiteText(res.runtime_warning)}`)
    } else {
      toast(`✅ ${t('services.policy_saved')}`)
    }
    await Promise.all([refresh(true), openDetail(saved, true)])
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  } finally {
    if (pageAlive) busy.value = false
  }
}

async function applyReconcile(body) {
  busy.value = true
  try {
    const res = await reconcileServices(body)
    if (!pageAlive) return
    if (res?.runtime_warning) {
      toast(`⚠ ${finiteText(res.runtime_warning)}`)
    } else {
      toast(`✅ ${t('services.reconcile_done')}`)
    }
    await refresh(true)
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  } finally {
    if (pageAlive) busy.value = false
  }
}

async function hideService() {
  if (!detail.value) return
  if (!confirm(t('services.confirm_hide', { name: finiteText(detail.value.name) }))) return
  busy.value = true
  try {
    await setServiceHidden(detail.value.id, true)
    if (!pageAlive) return
    toast(`✅ ${t('services.hidden')}`)
    closeDrawer()
    await refresh(true)
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  } finally {
    if (pageAlive) busy.value = false
  }
}

async function openLogs(svc) {
  loadServiceLogsModal().catch(() => {})
  const generation = ++logGeneration
  try {
    const result = await getServiceLogs(svc.id, 200)
    if (generation !== logGeneration || !pageAlive) return
    logModal.value = { id: svc.id, name: finiteText(svc.name), source: result.source, log: result.log }
  } catch (e) {
    if (generation !== logGeneration || !pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  }
}

async function reloadLogModal() {
  if (!logModal.value) return
  await openLogs(logModal.value)
}

async function loadDetailLogs() {
  if (!detail.value) return
  const generation = detailGeneration
  const id = detail.value.id
  try {
    const result = await getServiceLogs(id, 200)
    if (generation !== detailGeneration || !pageAlive) return
    detailLog.value = result.log || ''
    detailLogSource.value = result.source || ''
  } catch (e) {
    if (generation !== detailGeneration || !pageAlive) return
    detailLog.value = finiteText(e.message || e, '')
    detailLogSource.value = 'error'
  }
}

async function toggleProbeSetting({ key, value }) {
  if (!detail.value || !canManage.value) return
  busy.value = true
  try {
    const saved = detail.value
    await serviceProbeAction(saved.id, { action: 'toggle', key, value })
    if (!pageAlive) return
    toast(`✅ ${finiteText(key)}`)
    await Promise.all([refresh(true), openDetail(saved, true)])
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  } finally {
    if (pageAlive) busy.value = false
  }
}

async function runProbeCommand(act) {
  if (!detail.value || !canManage.value || !act?.id) return
  if (act.confirm && !window.confirm(t('services.confirm_action', { name: finiteText(detail.value.name || detail.value.id), action: finiteText(act.label) }))) return
  busy.value = true
  try {
    const saved = detail.value
    const res = await serviceProbeAction(saved.id, { action: 'command', id: act.id })
    if (!pageAlive) return
    const msg = res?.result?.message || act.label
    toast(`✅ ${finiteText(msg)}`)
    await Promise.all([refresh(true), openDetail(saved, true)])
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message || e))
  } finally {
    if (pageAlive) busy.value = false
  }
}

function onPtrRefresh() {
  void refresh(true)
}

onMounted(() => {
  pageAlive = true
  window.addEventListener('ptr-refresh', onPtrRefresh)
  refresh()
  timer = startVisibleInterval(() => refresh(false), 15000)
})
onUnmounted(() => {
  pageAlive = false
  detailGeneration += 1
  logGeneration += 1
  window.removeEventListener('ptr-refresh', onPtrRefresh)
  if (typeof timer === 'function') timer()
  for (const id of refreshTimers) clearTimeout(id)
  refreshTimers.clear()
})


// Escape dismisses the uninstall dialog, focus returns to whatever opened it,
// and Tab cannot wander to the page behind the overlay. The drawer and the
// logs modal wire their own useDismissable internally.
useDismissable(uninstallModal, () => { uninstallModal.value = null }, uninstallPanel)
</script>

<style scoped>
.svc-page { min-width: 0; }
.svc-toolbar { flex-wrap: wrap; gap: 8px; }
.svc-toolbar .search { min-width: 200px; flex: 1; }
.svc-summary { color: var(--sub); font-size: 12px; line-height: 1.4; min-width: 0; }
.toolbar-toggles { display: inline-flex; align-items: center; gap: 10px; white-space: nowrap; }
/* Size and colour come from the global .meta-count. */
.meta-count { font-weight: 600; }
/* Flat --down on the page canvas is 3.25:1 at this size; the --down-text token
   keeps it unmistakably the alarm red while clearing AA, same as button.danger. */
.warn-tag {
  margin-left: 8px; color: var(--down-text); font-weight: 600; font-size: 12px;
}
.problems-bar {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px;
  padding: 10px 14px; margin-bottom: 12px;
  background: color-mix(in srgb, var(--down) 5%, var(--card));
  border: 1px solid color-mix(in srgb, var(--down) 25%, var(--line));
  border-left: 3px solid var(--down);
  border-radius: var(--radius);
  font-size: 12px;
}
.prob-chip {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 3px 10px; border-radius: var(--radius-pill); background: var(--bg);
  border: 1px solid var(--line); cursor: pointer;
  transition: border-color .12s, background .12s;
}
.prob-chip:hover { border-color: var(--accent); background: var(--table-hover); }
.quick-links {
  display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px;
}
.state-chips,
.group-pills {
  display: flex; flex-wrap: wrap; gap: 6px; margin: 0 0 10px;
}
.pill-meta {
  margin-left: 5px; font-size: 11px; color: var(--sub); font-variant-numeric: tabular-nums;
}
.svc-telemetry-panel {
  background: var(--card); border: 1px solid var(--line); border-radius: var(--radius);
  padding: 10px 12px; margin-bottom: 10px;
}
.svc-telemetry-head {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
}
.svc-telemetry-kpis { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.svc-kpi-pill { display: inline-flex; align-items: baseline; gap: 6px; font-size: 12px; font-variant-numeric: tabular-nums; }
.svc-kpi-k { color: var(--sub); font-size: 11px; }
.svc-telemetry-body {
  display: grid; grid-template-columns: minmax(260px, 1.15fr) minmax(240px, 1fr);
  align-items: start; gap: 16px; margin-top: 10px; padding-top: 10px; border-top: 1px solid var(--line);
}
.svc-sub-label { font-size: 11px; font-weight: 600; color: var(--sub); margin-bottom: 6px; }
.svc-stacked-bar {
  display: flex; gap: 2px; height: 10px; border-radius: 999px; overflow: hidden;
  background: var(--bar-track); margin-bottom: 10px;
}
.svc-stacked-seg {
  appearance: none; border: none; border-radius: 0; padding: 0; margin: 0;
  min-width: 6px; min-height: 0; height: 100%; box-shadow: none; cursor: pointer;
  background: var(--seg-color, var(--accent)); transition: opacity .15s, filter .15s;
}
.svc-stacked-seg:hover { border: none; filter: brightness(1.08); }
.svc-stacked-seg:active { transform: none; }
.svc-stacked-seg.dimmed { opacity: 0.35; }
.svc-dist-legend { display: flex; flex-wrap: wrap; gap: 4px 8px; }
.svc-legend-item {
  display: inline-flex; align-items: center; gap: 5px; border: 1px solid transparent;
  background: transparent; box-shadow: none; min-height: 0; padding: 3px 7px;
  border-radius: 6px; font-size: 11.5px; line-height: 1.3; color: var(--txt); cursor: pointer;
  transition: background .12s, border-color .12s;
}
.svc-legend-item:hover { background: var(--table-hover); border-color: var(--line); filter: none; }
.svc-legend-item.active {
  background: var(--accent-wash);
  border-color: color-mix(in srgb, var(--accent) 45%, transparent);
  color: var(--on-accent-wash);
}
.svc-legend-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
.svc-legend-val { color: var(--sub); font-size: 10.5px; }
.svc-top-list { display: flex; flex-direction: column; gap: 4px; }
.svc-top-item {
  display: grid; grid-template-columns: minmax(90px, 1.3fr) 1fr auto; align-items: center;
  gap: 8px; border: none; background: transparent; box-shadow: none; min-height: 0;
  padding: 3px 6px; border-radius: 6px; cursor: pointer; text-align: left;
  color: var(--txt); font-size: 11.5px; line-height: 1.3;
}
.svc-top-item:hover { background: var(--table-hover); border: none; filter: none; }
.svc-top-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.svc-top-track { height: 6px; border-radius: 3px; background: var(--bar-track); overflow: hidden; }
.svc-top-fill { display: block; height: 100%; background: var(--accent); border-radius: 3px; }
.svc-top-val { font-size: 11px; color: var(--sub); font-variant-numeric: tabular-nums; }
.th-sort {
  display: inline-flex; align-items: center; gap: 4px; min-height: 22px;
  padding: 0 2px; border: none; background: transparent; box-shadow: none;
  color: inherit; font: inherit; cursor: pointer; white-space: nowrap;
}
.th-sort:hover { color: var(--txt); border: none; filter: none; }
.th-sort:focus-visible,
.svc-stacked-seg:focus-visible,
.svc-legend-item:focus-visible,
.svc-top-item:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.sort-ind { font-size: 10px; opacity: 0.75; }
.rss-cell-inner { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
.cpu-cell { white-space: nowrap; font-variant-numeric: tabular-nums; }
.card-metrics {
  display: flex; align-items: center; gap: 8px; font-size: 11.5px;
  color: var(--sub); margin-bottom: 6px; font-variant-numeric: tabular-nums;
}
:where(.chip) {
  border: 1px solid var(--line); background: var(--card); color: var(--txt);
  border-radius: var(--radius-pill); padding: 3px 10px; font-size: 12px; cursor: pointer;
  font-weight: 500; transition: border-color .12s, box-shadow .12s;
}
:where(.chip.active) { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent); }
:where(.chip-ok.active, .chip-ok) { border-color: color-mix(in srgb, var(--ok) 50%, var(--line)); }
:where(.chip-warn.active) { border-color: var(--warn); }
:where(.chip-down.active) { border-color: var(--down); }
.chip-muted { opacity: .85; }
/* --accent-text, not --accent: this is 10-12px label text on --card, and the
   raw accent measures 2.3-4.0:1 there in most themes (contrast.test.js). */
:where(.chip-sig) {
  border-color: color-mix(in srgb, var(--accent) 55%, var(--line)); color: var(--accent-text); font-weight: 600; cursor: default;
  display: inline-block; white-space: nowrap; overflow-wrap: normal; word-break: normal;
  max-width: 100%; overflow: hidden; text-overflow: ellipsis; vertical-align: middle;
}
.chip-inline { margin-left: 6px; padding: 1px 7px; font-size: 10px; vertical-align: middle; }
.chk { font-size: 12px; color: var(--sub); display: inline-flex; align-items: center; gap: 5px; }

.svc-table tr { cursor: pointer; transition: background .1s; }
.svc-table tr:hover { background: var(--table-hover); }
.svc-table tr.selected { background: color-mix(in srgb, var(--accent) 10%, transparent); }
:global([data-theme="macos"] .svc-table tr.selected),
:global([data-theme="macos"] .svc-table tr.selected td),
:global([data-theme="macos"] .svc-table tr.selected:hover),
:global([data-theme="macos"] .svc-table tr.selected:hover td),
:global([data-theme="macos-dark"] .svc-table tr.selected),
:global([data-theme="macos-dark"] .svc-table tr.selected td),
:global([data-theme="macos-dark"] .svc-table tr.selected:hover),
:global([data-theme="macos-dark"] .svc-table tr.selected:hover td) {
  background: var(--accent-fill);
  color: var(--on-accent);
  box-shadow: none;
}
:global([data-theme="macos"] .svc-table tr.selected .sub-id),
:global([data-theme="macos"] .svc-table tr.selected .detail-cell),
:global([data-theme="macos-dark"] .svc-table tr.selected .sub-id),
:global([data-theme="macos-dark"] .svc-table tr.selected .detail-cell) {
  /* The row's fill is --accent-fill; its ink has to be the paired token. */
  color: var(--on-accent);
}
.svc-table tr.bad { box-shadow: inset 3px 0 0 var(--down); }
.col-check { width: 32px; }
.sub-id { font-size: 10px; color: var(--sub); margin-top: 2px; }
.detail-cell { max-width: 220px; font-size: 12px; color: var(--sub); }
.detail-line { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
:global([data-theme="macos"] .svc-table tr.selected .probe-inline-pill),
:global([data-theme="macos-dark"] .svc-table tr.selected .probe-inline-pill) {
  color: var(--on-accent);
  opacity: 0.92;
}
.actions-cell { vertical-align: middle; }
.svc-table .actions-cell :deep(.act-row) { align-items: center; }
.kind-badge { font-size: 10px; }
.empty-row { text-align: center; color: var(--sub); padding: 24px; }
.bulk-bar {
  position: sticky; bottom: 10px; margin-top: 12px;
  display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
  padding: 10px 14px; background: var(--card); border: 1px solid var(--accent);
  border-radius: var(--radius); box-shadow: 0 4px 20px rgba(0,0,0,.15);
  z-index: 5;
}

.svc-grid { margin-bottom: 16px; }
.svc-card { cursor: pointer; transition: border-color .15s, transform .1s; }
:global(html:not([data-theme="glass"])) .svc-grid > .svc-card:nth-child(n+10) {
  content-visibility: auto;
  contain-intrinsic-size: auto none auto 140px;
}
@supports not (content-visibility: auto) {
  :global(html:not([data-theme="glass"])) .svc-grid > .svc-card:nth-child(n+10) {
    contain: layout style paint;
  }
}
.svc-card:hover { transform: translateY(-1px); }
.svc-card .row { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; }
.svc-card .name { font-weight: 600; flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.svc-card .detail { font-size: 12px; color: var(--sub); margin-bottom: 8px; min-height: 1.4em; }
.probe-inline-pill {
  margin-top: 2px; font-size: 11px; color: var(--accent-text);
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  font-variant-numeric: tabular-nums;
}
.probe-inline-pill.degraded { color: var(--warn-text); }
.probe-inline-pill.card-probe { margin-top: -4px; margin-bottom: 8px; }

.plain-list { margin: 0; padding-left: 18px; font-size: 11px; }

.reconcile-banner {
  margin: 0 0 12px;
  padding: 10px 12px;
  border-radius: var(--radius);
  border: 1px solid color-mix(in srgb, var(--accent) 45%, var(--line));
  background: color-mix(in srgb, var(--accent) 8%, var(--card));
}
.reconcile-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; font-size: 13px; }
.reconcile-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; padding-top: 6px; border-top: 1px dashed var(--line); }
.reconcile-msg { font-size: 12px; color: var(--txt); }
.reconcile-ops { display: flex; gap: 6px; flex-wrap: wrap; }

@media (max-width: 760px) {
  .svc-telemetry-body { grid-template-columns: 1fr; }
}
@media (max-width: 640px) {
  .detail-cell { max-width: 100px; }
  .svc-toolbar .search { min-width: 0; flex: 1 1 140px; }
}
</style>
