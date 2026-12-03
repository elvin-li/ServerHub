<template>
  <div>
    <!-- No visible page title on this layout; see Dashboard.vue. -->
    <h1 class="sr-only">{{ t('settings.title') }}</h1>
    <!-- Appearance & Language -->
    <div v-if="tab==='appearance'">
      <div class="card" style="margin-bottom:12px">
        <h2 class="section-title" style="margin-top:0">{{ t('appearance.language') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('appearance.language_hint') }}</p>
        <div class="lang-row">
          <button
            v-for="l in locales"
            :key="l.id"
            type="button"
            :class="{ active: locale === l.id }"
            :aria-pressed="locale === l.id"
            @click="pickLocale(l.id)"
          >{{ finiteText(asRecord(l).native) }}</button>
        </div>
      </div>

      <div class="card" style="margin-bottom:12px">
        <h2 class="section-title" style="margin-top:0">{{ t('theme.title') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('appearance.theme_hint') }}</p>
        <label class="follow-system-row" style="display:flex;align-items:center;gap:8px;margin:0 0 12px;cursor:pointer">
          <input
            type="checkbox"
            data-test="follow-system"
            :checked="followSystemOn"
            @change="pickFollowSystem($event.target.checked)"
          >
          {{ t('theme.system') }}
        </label>
        <div class="theme-grid">
          <button
            v-for="th in themes"
            :key="th.id"
            type="button"
            class="theme-card"
            :class="{ active: (appliedTheme ?? theme) === th.id }"
            :aria-pressed="(appliedTheme ?? theme) === th.id"
            @click="pickTheme(th.id)"
          >
            <div class="swatches">
              <i v-for="(c, i) in asArray(th.swatches)" :key="i" :style="{ background: c }"></i>
            </div>
            <div class="t-name">{{ t(th.labelKey) }}</div>
          </button>
        </div>
      </div>

      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('theme.density') }}</h2>
        <div class="density-row">
          <button
            v-for="d in densities"
            :key="d.id"
            type="button"
            :class="{ active: density === d.id }"
            :aria-pressed="density === d.id"
            @click="pickDensity(d.id)"
          >{{ t(d.labelKey) }}</button>
        </div>
        <div class="btns" style="margin-top:14px">
          <button class="primary" :disabled="saving" @click="syncUiToServer">{{ t('appearance.save_server') }}</button>
        </div>
      </div>
    </div>

    <!-- Identity -->
    <div v-else-if="tab==='identity'" class="two-col">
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

    <div v-else-if="tab==='panel' && form" class="two-col">
      <SettingsLauncher />

      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.host_paths') }}</h2>
        <div class="form-grid">
          <label>{{ t('settings.host_ip') }}</label>
          <input v-model="form.host_ip" type="text" placeholder="auto" :aria-label="t('settings.host_ip')" />
          <label>{{ t('settings.probe_current') }}</label>
          <div class="mono">{{ finiteText(host?.lan_ip, '') || finiteText(host?.host_ip) }}</div>
          <label>{{ t('settings.hostname') }}</label>
          <div class="mono">{{ finiteText(host?.hostname) }}</div>
          <label>{{ t('settings.platform') }}</label>
          <div class="mono" style="font-size:12px">{{ finiteText(host?.platform) }}</div>
          <label>docker / orb</label>
          <div class="mono" style="font-size:12px">{{ finiteText(form.paths?.docker) }} · {{ finiteText(form.paths?.orb) }}</div>
        </div>
      </div>

      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.auth') }}</h2>
        <div class="form-grid">
          <label>{{ t('settings.auth_enable') }}</label>
          <div>{{ t('common.on') }}</div>
          <label>{{ t('settings.auth_localhost') }}</label>
          <div>{{ t('common.off') }}</div>
          <label>{{ t('settings.current_account') }}</label>
          <div class="mono">{{ finiteText(form.auth.username) }}</div>
        </div>
        <p class="hint">{{ t('settings.auth_hint') }}</p>
      </div>

      <div class="card password-card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.password_management') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.password_management_hint') }}</p>
        <div class="form-grid">
          <label>{{ t('settings.username') }}</label>
          <input v-model.trim="accountForm.username" type="text" autocomplete="username" maxlength="64" :aria-label="t('settings.username')" />
          <label>{{ t('settings.current_password') }}</label>
          <input v-model="accountForm.currentPassword" type="password" autocomplete="current-password" :aria-label="t('settings.current_password')" />
          <label>{{ t('settings.new_password') }}</label>
          <input v-model="accountForm.newPassword" type="password" autocomplete="new-password" minlength="10" :aria-label="t('settings.new_password')" />
          <label>{{ t('settings.confirm_password') }}</label>
          <input v-model="accountForm.confirmPassword" type="password" autocomplete="new-password" minlength="10" :aria-label="t('settings.confirm_password')" />
        </div>
        <div class="password-footer">
          <span class="hint password-state" :class="{ bad: !!passwordMessage() }">{{ finiteText(passwordMessage(), '') || t('settings.password_rule') }}</span>
          <button class="primary" :disabled="savingPassword || !!passwordValidation()" @click="savePassword">
            {{ savingPassword ? t('settings.updating_password') : t('settings.update_password') }}
          </button>
        </div>
      </div>

      <SettingsTwofa />

      <SettingsApiKeys />

      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.intervals') }}</h2>
        <div class="form-grid">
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
        <p class="hint">{{ t('settings.intervals_hint') }}</p>
      </div>
    </div>

    <div v-else-if="tab==='notify' && form" class="two-col">
      <NotifyChannels />
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.notify') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.notify_legacy_hint') }}</p>
        <div class="form-grid">
          <!-- The grid <label>s are not associated with their controls (no
               for/id), so every checkbox needs its own aria-label; the text
               inputs below already carry theirs. -->
          <label>{{ t('settings.notify_enable') }}</label>
          <input type="checkbox" v-model="form.notify.enabled" :aria-label="t('settings.notify_enable')" />
          <label>{{ t('settings.include_warn') }}</label>
          <input type="checkbox" v-model="form.notify.include_warn" :aria-label="t('settings.include_warn')" />
          <label>{{ t('settings.notify_resolve') }}</label>
          <input type="checkbox" v-model="form.notify.notify_resolve" :aria-label="t('settings.notify_resolve')" />
          <label>{{ t('notifych.f_ha_url') }}</label>
          <input v-model="form.notify.ha_url" type="text" :aria-label="t('notifych.f_ha_url')" />
          <label>{{ t('notifych.f_ha_service') }}</label>
          <input v-model="form.notify.ha_service" type="text" placeholder="notify.notify" :aria-label="t('notifych.f_ha_service')" />
          <label>{{ t('notifych.f_ha_token') }}</label>
          <input v-model="form.notify.ha_token" type="password" :aria-label="t('notifych.f_ha_token')" />
          <label>{{ t('notifych.f_ha_webhook_url') }}</label>
          <input v-model="form.notify.ha_webhook_url" type="text" :aria-label="t('notifych.f_ha_webhook_url')" />
        </div>
        <div class="btns" style="margin-top:10px">
          <button @click="testNotify" :disabled="saving">{{ t('settings.test_notify') }}</button>
          <button @click="forceCheck" :disabled="saving">{{ t('settings.force_check') }}</button>
        </div>
      </div>
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.thresholds') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.thresholds_hint') }}</p>
        <div class="form-grid">
          <label>{{ t('settings.th_enable') }}</label>
          <input type="checkbox" v-model="form.thresholds.enabled" :aria-label="t('settings.th_enable')" />
          <label>{{ t('settings.th_cpu') }}</label>
          <input v-model.number="form.thresholds.cpu_pct" type="number" min="50" max="100" :aria-label="t('settings.th_cpu')" />
          <label>{{ t('settings.th_mem') }}</label>
          <input v-model.number="form.thresholds.mem_pct" type="number" min="50" max="100" :aria-label="t('settings.th_mem')" />
          <label>{{ t('settings.th_disk') }}</label>
          <input v-model.number="form.thresholds.disk_pct" type="number" min="50" max="100" :aria-label="t('settings.th_disk')" />
          <label>{{ t('settings.th_cooldown') }}</label>
          <input v-model.number="form.thresholds.cooldown_sec" type="number" min="60" max="86400" :aria-label="t('settings.th_cooldown')" />
        </div>
        <p class="hint">{{ t('settings.th_cooldown_hint') }}</p>

        <!-- Own switch, not gated on th_enable: usage alerts and "this disk is
             dying" have very different signal-to-noise, and an operator who muted
             the chatty one must not lose the one that matters.  min/max mirror the
             server's ThresholdsPatch, which rejects anything outside them. -->
        <h2 class="section-title">{{ t('settings.th_smart') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.th_smart_hint') }}</p>
        <div class="form-grid">
          <label>{{ t('settings.th_smart_enable') }}</label>
          <input type="checkbox" v-model="form.thresholds.smart_enabled" :aria-label="t('settings.th_smart_enable')" />
          <label>{{ t('settings.th_smart_temp') }}</label>
          <input v-model.number="form.thresholds.smart_temp_c" type="number" min="30" max="95" :aria-label="t('settings.th_smart_temp')" />
          <label>{{ t('settings.th_smart_wear') }}</label>
          <input v-model.number="form.thresholds.smart_wear_pct" type="number" min="50" max="100" :aria-label="t('settings.th_smart_wear')" />
          <label>{{ t('settings.th_smart_spare') }}</label>
          <input v-model.number="form.thresholds.smart_spare_pct" type="number" min="1" max="50" :aria-label="t('settings.th_smart_spare')" />
        </div>
        <!-- Available Spare counts down, so this one is a floor.  Without saying so
             the field reads like every other limit on this page and gets set to 90,
             which alerts on every healthy disk. -->
        <p class="hint">{{ t('settings.th_smart_spare_hint') }}</p>
      </div>

      <SettingsUps />
    </div>

    <div v-else-if="tab==='docker'">
      <LoadFailure v-if="dockerError" :detail="dockerError" :retry="loadDockerInfo" />
      <div class="card" v-if="dockerInfo">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.docker_engine') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.docker_hint') }}</p>
        <div class="form-grid" v-if="dockerInfo.engine_up">
          <label>{{ t('common.engine') }}</label>
          <div><span class="badge ok">{{ t('common.running') }}</span> {{ finiteText(dockerInfo.info?.Name, '') }}</div>
          <label>{{ t('settings.version') }}</label>
          <div class="mono">{{ finiteText(dockerInfo.info?.ServerVersion) }}</div>
          <label>OrbStack</label>
          <div class="mono">{{ finiteText(dockerInfo.orb_version) }}</div>
          <label>OS / Arch</label>
          <div class="mono">{{ finiteText(dockerInfo.info?.OperatingSystem) }} · {{ finiteText(dockerInfo.info?.Architecture) }}</div>
          <label>CPU / RAM</label>
          <div>{{ finiteN(dockerInfo.info?.NCPU) }} · {{ memGb(dockerInfo.info?.MemTotal) }} GB</div>
          <label>{{ t('docker.driver') }}</label>
          <div class="mono">{{ finiteText(dockerInfo.info?.Driver) }} · {{ finiteText(dockerInfo.info?.DockerRootDir) }}</div>
          <label>{{ t('docker.containers') }}</label>
          <div>
            {{ t('common.running') }} {{ finiteN(dockerInfo.info?.ContainersRunning, 0) }}
            · {{ t('common.stopped') }} {{ finiteN(dockerInfo.info?.ContainersStopped, 0) }}
            · images {{ finiteN(dockerInfo.info?.Images, 0) }}
          </div>
        </div>
        <div v-else class="placeholder">{{ finiteText(dockerInfo.message, '') || t('common.off') }}</div>
        <div class="btns" style="margin-top:12px">
          <router-link class="btn primary" to="/containers">{{ t('nav.docker') }}</router-link>
          <button @click="loadDockerInfo">{{ t('common.refresh') }}</button>
        </div>
      </div>
      <div v-else-if="!dockerError" class="placeholder">{{ t('common.loading') }}</div>
    </div>

    <!-- VMs -->
    <div v-else-if="tab==='vms'" class="two-col">
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.vm_manager') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.vm_hint') }}</p>
        <!-- Same empty-vs-failed distinction as the Date & Time tab: the
             colored line in the list card names the failure but offers no
             retry and is never announced. -->
        <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
        <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
        <div class="form-grid" v-if="sysBundle?.vms">
          <label>UTM</label>
          <div>
            <span class="badge" :class="sysBundle.vms.utm_available ? 'ok' : 'warn'">
              {{ asRecord(asRecord(sysBundle).vms).utm_available ? t('common.ok') : '—' }}
            </span>
          </div>
          <label>OrbStack</label>
          <div>
            <span class="badge" :class="sysBundle.vms.orb_available ? 'ok' : 'warn'">
              {{ asRecord(asRecord(sysBundle).vms).orb_available ? t('common.ok') : '—' }}
            </span>
          </div>
          <label>{{ t('settings.vm_total') }}</label>
          <div>{{ finiteN(sysBundle.vms.total, 0) }} · {{ t('common.running') }} {{ finiteN(sysBundle.vms.running, 0) }}</div>
        </div>
        <div class="btns" style="margin-top:12px">
          <router-link class="btn primary" to="/vms">{{ t('nav.vms') }}</router-link>
          <button @click="loadSysBundle">{{ t('common.refresh') }}</button>
        </div>
      </div>
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.vm_list') }}</h2>
        <div v-if="sysBundleError && !sysBundle" class="sub" style="color:var(--down-text)">{{ finiteText(sysBundleError) }}</div>
        <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
        <div class="table-wrap" v-else-if="asArray(sysBundle.vms?.items).length">
        <table class="dense fit-m">
          <thead><tr><th>{{ t('common.name') }}</th><th>{{ t('common.status') }}</th><th>{{ t('settings.col_backend') }}</th></tr></thead>
          <tbody>
            <tr v-for="v in asArray(asRecord(asRecord(sysBundle).vms).items)" :key="finiteText(asRecord(v).id)">
              <td>{{ finiteText(asRecord(v).name) }}</td>
              <td><span class="badge">{{ finiteText(asRecord(v).state) }}</span></td>
              <td class="mono">{{ finiteText(asRecord(v).backend) }}</td>
            </tr>
          </tbody>
        </table>
        </div>
        <div v-else class="sub">{{ t('settings.vm_empty') }}</div>
      </div>
    </div>

    <!-- Date & Time -->
    <div v-else-if="tab==='datetime'" class="two-col">
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.datetime') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.datetime_hint') }}</p>
        <!-- The read-only system tabs render nothing but their headings while
             the bundle is missing, so a failed read looked like an empty page
             with no explanation and no way to retry. -->
        <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
        <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
        <div class="form-grid" v-if="sysBundle?.datetime">
          <label>{{ t('settings.now') }}</label>
          <div class="mono">{{ finiteText(sysBundle.datetime.now) }}</div>
          <label>{{ t('settings.timezone') }}</label>
          <div class="mono">{{ finiteText(sysBundle.datetime.timezone) }}</div>
          <label>NTP</label>
          <div>
            <span class="badge" :class="sysBundle.datetime.ntp_enabled ? 'ok' : 'warn'">
              {{ asRecord(asRecord(sysBundle).datetime).ntp_enabled == null ? '—' : (asRecord(asRecord(sysBundle).datetime).ntp_enabled ? t('common.on') : t('common.off')) }}
            </span>
            <span class="mono" style="margin-left:8px">{{ finiteText(sysBundle.datetime.ntp_server, '') }}</span>
          </div>
          <label>Unix</label>
          <div class="mono">{{ finiteN(sysBundle.datetime.unix) }}</div>
        </div>
        <p class="hint">{{ finiteText(sysBundle?.datetime?.hint) }}</p>
        <div class="btns" style="margin-top:10px">
          <button class="primary" @click="loadSysBundle">{{ t('common.refresh') }}</button>
        </div>
      </div>
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.shortcuts') }}</h2>
        <div class="btns" style="flex-direction:column;align-items:stretch">
          <router-link class="btn" to="/scheduler">{{ t('nav.scheduler') }}</router-link>
          <router-link class="btn" to="/maintenance">{{ t('nav.maintenance') }}</router-link>
        </div>
      </div>
    </div>

    <!-- Power + UPS -->
    <div v-else-if="tab==='power'" class="two-col">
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

    <!-- Disk -->
    <div v-else-if="tab==='disk'" class="two-col">
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.disk') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.disk_hint') }}</p>
        <!-- Same empty-vs-failed distinction as the Date & Time tab: the
             colored line in the disk-power card names the failure but offers
             no retry and is never announced. -->
        <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
        <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
        <div class="form-grid" v-if="sysBundle?.disk">
          <label>disksleep</label>
          <div>{{ finiteN(sysBundle.disk.disksleep_minutes) }} {{ t('settings.minutes') }}</div>
          <label>{{ t('settings.disk_count') }}</label>
          <div>{{ finiteN(sysBundle.disk.disk_count, 0) }}</div>
        </div>
        <p class="hint">{{ finiteText(sysBundle?.disk?.hint) }}</p>
        <div class="btns" style="margin-top:10px">
          <router-link class="btn primary" to="/main">{{ t('nav.main') }}</router-link>
        </div>
      </div>
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.disk_power') }}</h2>
        <div v-if="sysBundleError && !sysBundle" class="sub" style="color:var(--down-text)">{{ finiteText(sysBundleError) }}</div>
        <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
        <div class="table-wrap" v-else-if="asArray(sysBundle.disk?.power_disks).length">
        <table class="dense fit-m">
          <thead><tr><th>{{ t('settings.disk') }}</th><th>{{ t('common.status') }}</th><th>{{ t('common.size') }}</th></tr></thead>
          <tbody>
            <tr v-for="d in asArray(asRecord(asRecord(sysBundle).disk).power_disks)" :key="finiteText(asRecord(d).id)">
              <td>{{ finiteText(asRecord(d).name) }}</td>
              <td><span class="badge">{{ finiteText(asRecord(d).power_state) }}</span></td>
              <td class="mono">{{ sizeGb(asRecord(d).size_gb) }}</td>
            </tr>
          </tbody>
        </table>
        </div>
        <div v-else class="sub">{{ t('settings.disk_power_empty') }}</div>
      </div>
    </div>

    <!-- Network -->
    <div v-else-if="tab==='network'" class="two-col">
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.network') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.network_hint') }}</p>
        <!-- Same empty-vs-failed distinction as the Date & Time tab. -->
        <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
        <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
        <div class="form-grid" v-if="sysBundle?.alias_auto">
          <label>{{ t('settings.auto_bind') }}</label>
          <div>
            <span class="badge" :class="sysBundle.alias_auto.config?.auto_bind ? 'ok' : 'warn'">
              {{ asRecord(asRecord(asRecord(sysBundle).alias_auto).config).auto_bind ? t('common.on') : t('common.off') }}
            </span>
          </div>
          <label>{{ t('settings.preferred_nic') }}</label>
          <div class="mono" v-if="sysBundle.alias_auto.preferred">
            {{ finiteText(sysBundle.alias_auto.preferred.device) }} · {{ finiteText(sysBundle.alias_auto.preferred.service) }}
            · {{ finiteText(sysBundle.alias_auto.preferred.primary_ip) }}
          </div>
          <div v-else style="color:var(--down-text)">—</div>
          <label>{{ t('settings.managed_ips') }}</label>
          <div>
            <span v-for="ip in asArray(sysBundle.alias_auto.config?.ips)" :key="ip" class="badge ok" style="margin-right:4px">{{ finiteText(ip) }}</span>
          </div>
        </div>
        <div class="btns" style="margin-top:12px">
          <router-link class="btn primary" to="/network">{{ t('nav.network') }}</router-link>
          <button @click="runAliasAlign" :disabled="saving">{{ t('settings.align_alias') }}</button>
          <button @click="loadSysBundle">{{ t('common.refresh') }}</button>
        </div>
      </div>
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.shortcuts') }}</h2>
        <div class="btns" style="flex-direction:column;align-items:stretch">
          <router-link class="btn" to="/network">{{ t('nav.network') }}</router-link>
          <router-link class="btn" to="/gateway">{{ t('nav.gateway') }}</router-link>
          <router-link class="btn" to="/wireguard">{{ t('nav.wireguard') }}</router-link>
          <router-link class="btn" to="/bookmarks">{{ t('nav.bookmarks') }}</router-link>
        </div>
      </div>
    </div>

    <!-- Shares -->
    <div v-else-if="tab==='shares'" class="two-col">
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.shares') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.shares_hint') }}</p>
        <!-- Same empty-vs-failed distinction as the Date & Time tab. -->
        <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
        <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
        <div class="form-grid" v-if="sysBundle?.shares">
          <label>smbd</label>
          <div>
            <span class="badge" :class="sysBundle.shares.smb_running ? 'ok' : 'down'">
              {{ asRecord(asRecord(sysBundle).shares).smb_running ? t('common.running') : t('common.off') }}
            </span>
          </div>
          <label>{{ t('settings.share_count') }}</label>
          <div>{{ finiteN(sysBundle.shares.share_count, 0) }}</div>
        </div>
        <p class="hint">{{ finiteText(sysBundle?.shares?.hint) }}</p>
        <div class="btns" style="margin-top:10px">
          <router-link class="btn primary" to="/shares">{{ t('nav.shares') }}</router-link>
          <router-link class="btn" to="/users">{{ t('nav.users') }}</router-link>
        </div>
      </div>
    </div>

    <!-- Scheduler -->
    <div v-else-if="tab==='scheduler'" class="two-col">
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.scheduler') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.scheduler_hint') }}</p>
        <!-- Same empty-vs-failed distinction as the Date & Time tab. -->
        <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
        <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
        <div class="form-grid" v-if="sysBundle?.scheduler">
          <label>{{ t('settings.timer_count') }}</label>
          <div>{{ finiteN(sysBundle.scheduler.count, 0) }}</div>
        </div>
        <div class="table-wrap" style="margin-top:10px" v-if="asArray(sysBundle?.scheduler?.timers).length">
        <table class="dense fit-m">
          <thead><tr><th>{{ t('common.name') }}</th><th>{{ t('settings.col_interval') }}</th></tr></thead>
          <tbody>
            <tr v-for="(tm, i) in asArray(asRecord(asRecord(sysBundle).scheduler).timers).slice(0, 15)" :key="i">
              <td class="mono" style="font-size:11px">{{ finiteText(asRecord(tm).label) }}</td>
              <td class="mono">{{ finiteN(asRecord(tm).interval, null) != null ? withUnit(asRecord(tm).interval, 's') : (asRecord(tm).calendar ? 'cal' : '—') }}</td>
            </tr>
          </tbody>
        </table>
        </div>
        <div class="btns" style="margin-top:12px">
          <router-link class="btn primary" to="/scheduler">{{ t('nav.scheduler') }}</router-link>
          <router-link class="btn" to="/maintenance">{{ t('nav.maintenance') }}</router-link>
          <button @click="loadSysBundle">{{ t('common.refresh') }}</button>
        </div>
      </div>
    </div>

    <!-- Management Access -->
    <div v-else-if="tab==='access'" class="two-col">
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.access') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.access_hint') }}</p>
        <!-- Same empty-vs-failed distinction as the Date & Time tab. -->
        <LoadFailure v-if="sysBundleError && !sysBundle" :detail="sysBundleError" :retry="loadSysBundle" />
        <div v-else-if="!sysBundle" class="sub">{{ t('common.loading') }}</div>
        <div class="form-grid" v-if="sysBundle?.management">
          <label>{{ t('settings.panel_port') }}</label>
          <div class="mono">{{ finiteN(sysBundle.management.panel_port) }}</div>
          <label>{{ t('settings.auth') }}</label>
          <div>
            <span class="badge" :class="sysBundle.management.auth_enabled ? 'ok' : 'warn'">
              {{ asRecord(asRecord(sysBundle).management).auth_enabled ? t('common.on') : t('common.off') }}
            </span>
            · {{ finiteText(sysBundle.management.username) }}
          </div>
          <label>{{ t('settings.auth_localhost') }}</label>
          <div>{{ asRecord(asRecord(sysBundle).management).allow_localhost ? t('common.yes') : t('common.no') }}</div>
          <label>{{ t('tools.host_ip') }}</label>
          <div class="mono">{{ finiteText(sysBundle.management.host_ip) }}</div>
          <label>Nginx HTTPS</label>
          <div class="mono">{{ finiteText(sysBundle.management.nginx_https) }}</div>
          <label>{{ t('settings.version') }}</label>
          <div>
            ServerHub {{ finiteText(sysBundle.management.version) }}
            <template v-if="sysBundle.management.panel_update?.update_available">
              · {{ t('settings.update_available', { v: finiteText(sysBundle.management.panel_update.latest) }) }}
              <router-link class="btn tiny primary" to="/tools?tab=updates">{{ t('dashboard.open_updates') }}</router-link>
            </template>
          </div>
        </div>
        <div class="btns" style="margin-top:12px">
          <button class="primary" @click="switchTab('panel')">{{ t('settings.edit_panel') }}</button>
          <a class="btn" href="/api/export/services-yaml" download="services.yaml">{{ t('settings.export_yaml') }}</a>
        </div>
      </div>
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.paths') }}</h2>
        <div class="mono" style="font-size:11px;line-height:1.6" v-if="sysBundle?.management?.paths">
          <div>BASE: {{ finiteText(sysBundle.management.paths.base) }}</div>
          <div>YAML: {{ finiteText(sysBundle.management.paths.services_yaml) }}</div>
          <div v-if="sysBundle.management.paths.data">DATA: {{ finiteText(sysBundle.management.paths.data) }}</div>
        </div>
        <div class="btns" style="margin-top:12px;flex-direction:column;align-items:stretch">
          <router-link class="btn" to="/modules">{{ t('nav.modules') }}</router-link>
          <router-link class="btn" to="/health">{{ t('nav.health') }}</router-link>
          <router-link class="btn" to="/backups">{{ t('nav.backups') }}</router-link>
        </div>
      </div>
    </div>

    <!-- Advanced / Other -->
    <div v-else-if="tab==='advanced' && form">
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

    <!-- Diagnostics -->
    <div v-else-if="tab==='diagnostics'" class="two-col">
      <div class="card">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.diagnostics') }}</h2>
        <p class="hint" style="margin-top:0">{{ t('settings.diagnostics_hint') }}</p>
        <div class="btns" style="flex-direction:column;align-items:stretch">
          <button class="primary" :disabled="saving" @click="runDiagnostics">{{ t('settings.gen_diagnostics') }}</button>
          <a class="btn" href="/api/diagnostics/download">{{ t('settings.download_diagnostics') }}</a>
          <a class="btn" href="/api/export/services-yaml" download="services.yaml">{{ t('settings.export_yaml') }}</a>
          <router-link class="btn" to="/health">{{ t('nav.health') }}</router-link>
          <router-link class="btn" to="/logs">{{ t('nav.logs') }}</router-link>
        </div>
        <!-- role=status: the saved path (or the save failure) lands here after
             the click; without a live region it appeared silently. -->
        <p class="hint" v-if="diagMsg" style="margin-top:12px" role="status">{{ finiteText(diagMsg) }}</p>
      </div>
      <div class="card" v-if="diagPreview">
        <h2 class="section-title" style="margin-top:0">{{ t('settings.diag_preview') }}</h2>
        <pre class="mono" style="font-size:11px;max-height:360px;overflow:auto;margin:0;white-space:pre-wrap" role="status" aria-live="polite">{{ finiteText(diagPreview) }}</pre>
      </div>
    </div>

    <div class="toolbar" style="margin-top:16px" v-if="form && (tab==='panel' || tab==='notify')">
      <button class="primary" :disabled="saving" @click="save">{{ t('settings.save_settings') }}</button>
      <button :disabled="saving" @click="load">{{ t('common.reload') }}</button>
      <a class="btn" href="/api/export/services-yaml" download="services.yaml">{{ t('settings.export_yaml') }}</a>
    </div>
    <LoadFailure
      v-else-if="formError && !form && !['identity','docker','appearance','datetime','power','disk','network','shares','access','vms','scheduler','diagnostics'].includes(tab)"
      :detail="formError"
      :retry="load"
    />
    <div
      v-else-if="!form && !formError && !['identity','docker','appearance','datetime','power','disk','network','shares','access','vms','scheduler','diagnostics'].includes(tab)"
      class="placeholder"
    >{{ t('common.loading') }}</div>
  </div>
</template>

<script setup>
import { computed, defineAsyncComponent, inject, onMounted, onUnmounted, provide, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { asArray, asRecord, finiteN, finiteText, jsonText, withUnit } from '../lib/finite'
import {
  changeAuthPassword, controlPanelService, forceAlertCheck, generateDiagnostics, getDockerInfo,
  getHost, getIdentity, getLauncherStatus, getSettings, getSystemSettings,
  putIdentity, putSettings,
  runAliasAutoBind, setPowerSetting,
  testNotify as apiTest,
} from '../api/client'
import { injectI18n } from '../i18n'
import { injectTheme } from '../theme'
import LoadFailure from '../components/LoadFailure.vue'

// Each of these is the whole body of one tab section, so they load when that tab
// is first shown instead of inflating the Settings chunk for every tab.
const NotifyChannels = defineAsyncComponent(() => import('../components/NotifyChannels.vue'))
const ServiceSignatures = defineAsyncComponent(() => import('../components/ServiceSignatures.vue'))
const GroupRules = defineAsyncComponent(() => import('../components/GroupRules.vue'))
// The self-contained cards of the panel and notify tabs: each owns its requests and loads when
// its tab first shows. Their data survives a tab switch through `settingsRetained`.
const SettingsLauncher = defineAsyncComponent(() => import('../components/SettingsLauncher.vue'))
const SettingsTwofa = defineAsyncComponent(() => import('../components/SettingsTwofa.vue'))
const SettingsApiKeys = defineAsyncComponent(() => import('../components/SettingsApiKeys.vue'))
const SettingsUps = defineAsyncComponent(() => import('../components/SettingsUps.vue'))

const toast = inject('toast')
const route = useRoute()
const router = useRouter()
const { t, locale, locales, setLocale } = injectI18n()
const {
  theme, appliedTheme, density, themes, densities, followSystem,
  setTheme, setFollowSystem, setDensity,
} = injectTheme()
const followSystemOn = computed(() => {
  const v = followSystem
  if (v && typeof v === 'object' && 'value' in v) return !!v.value
  return !!v
})

const tab = ref('appearance')
const form = ref(null)
const formError = ref('')
const host = ref(null)
const identity = ref(null)
const identityForm = ref({ computer_name: '', comment: '', host_ip: '' })
// Whether identityForm holds the server's real values. Save is blocked until it
// does: the form starts blank, saveIdentity() sends comment and host_ip
// unconditionally, and the Identity tab renders with an enabled Save button
// regardless of whether loadIdentity() succeeded. Saving after a failed load
// therefore wrote empty strings over the stored comment and over host_ip -- the
// value that resolves every app's link across the whole panel.
const identityLoaded = ref(false)
const identityError = ref('')
const dockerInfo = ref(null)
const dockerError = ref('')
const sysBundle = ref(null)
const sysBundleError = ref('')
//: How many sleep assertions the backend found but did not send.  A panel that
//: predates `assertion_count` sends none, so fall back to the row count and keep
//: the note hidden rather than claiming the list is short.
const hiddenAssertions = computed(() => {
  const power = sysBundle.value?.power
  if (!power) return 0
  const shown = asArray(power.assertions).length
  const total = finiteN(power.assertion_count, shown)
  return Math.max(0, total - shown)
})
let pageAlive = true
let loadGeneration = 0
let saveGeneration = 0
let savingPasswordGeneration = 0

function beginSaving() {
  const generation = ++saveGeneration
  saving.value = true
  return generation
}
function endSaving(generation) {
  if (generation === saveGeneration && pageAlive) saving.value = false
}
const powerForm = ref({ sleep: 0, displaysleep: 10, disksleep: 0, womp: 1 })
const saving = ref(false)
// The UPS card saves through the page's own flag, so it and the other buttons still block each other.
provide('settingsSaving', { saving, beginSaving, endSaving })
provide('settingsRetained', new Map())
const diagMsg = ref('')
const diagPreview = ref('')
const savingPassword = ref(false)
const accountForm = ref({ username: '', currentPassword: '', newPassword: '', confirmPassword: '' })
const tabs = [
  { id: 'appearance', labelKey: 'settings.tab_appearance' },
  { id: 'identity', labelKey: 'settings.tab_identity' },
  { id: 'datetime', labelKey: 'settings.tab_datetime' },
  { id: 'network', labelKey: 'settings.tab_network' },
  { id: 'disk', labelKey: 'settings.tab_disk' },
  { id: 'power', labelKey: 'settings.tab_power' },
  { id: 'docker', labelKey: 'settings.tab_docker' },
  { id: 'vms', labelKey: 'settings.tab_vms' },
  { id: 'notify', labelKey: 'settings.tab_notify' },
  { id: 'shares', labelKey: 'settings.tab_shares' },
  { id: 'scheduler', labelKey: 'settings.tab_scheduler' },
  { id: 'access', labelKey: 'settings.tab_access' },
  { id: 'advanced', labelKey: 'settings.tab_advanced' },
  { id: 'diagnostics', labelKey: 'settings.tab_diagnostics' },
  { id: 'panel', labelKey: 'settings.tab_panel' },
]

function memGb(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n <= 0) return '—'
  return (n / 2 ** 30).toFixed(1)
}

function sizeGb(value) {
  const n = Number(value)
  return Number.isFinite(n) ? `${n} GB` : '—'
}

function normalizeTab(id) {
  return tabs.some((tb) => tb.id === id) ? id : 'appearance'
}

function queryTab() {
  const q = route.query?.tab
  const raw = Array.isArray(q) ? q[0] : q
  return typeof raw === 'string' ? raw : ''
}

function applyTab(id) {
  const next = normalizeTab(id)
  if (next === tab.value) return
  tab.value = next
  if (next === 'docker') loadDockerInfo()
  if (['datetime', 'power', 'disk', 'network', 'shares', 'access', 'vms', 'scheduler', 'advanced', 'diagnostics'].includes(next)) {
    loadSysBundle()
  }
}

function switchTab(id) {
  const next = normalizeTab(id)
  if (next !== normalizeTab(queryTab())) {
    router.replace({ query: { ...route.query, tab: next } })
  }
  applyTab(next)
}

// Each tab loader sequences its own reads. They used to compare the counter
// that load() (Reload, or a save that reloads) bumps, so a Reload while a
// tab's read was in flight dropped that reply and left the tab on "Loading…"
// until the operator switched tabs.
const readGenerations = Object.create(null)
function beginRead(key) {
  readGenerations[key] = (readGenerations[key] || 0) + 1
  return readGenerations[key]
}
function readCurrent(key, generation) {
  return pageAlive && readGenerations[key] === generation
}

async function loadSysBundle() {
  const generation = beginRead('sysBundle')
  try {
    const next = asRecord(await getSystemSettings())
    if (!readCurrent('sysBundle', generation)) return
    sysBundle.value = next
    sysBundleError.value = ''
    const power = asRecord(next.power)
    const p = asRecord(power.settings)
    powerForm.value = {
      sleep: p.sleep ?? power.sleep ?? 0,
      displaysleep: p.displaysleep ?? sysBundle.value?.power?.displaysleep ?? 10,
      disksleep: p.disksleep ?? sysBundle.value?.power?.disksleep ?? 0,
      womp: p.womp ?? sysBundle.value?.power?.womp ?? 1,
    }
  } catch (e) {
    if (!readCurrent('sysBundle', generation)) return
    sysBundleError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  }
}

function softText(j, fallbackKey = 'common.fail') {
  if (j?.code) {
    const key = `err.${j.code}`
    const translated = t(key, j.params || {})
    if (translated !== key) return translated
  }
  return finiteText(j?.message, '') || t(fallbackKey)
}

async function applyPower(key) {
  const generation = beginSaving()
  try {
    const value = powerForm.value[key]
    const result = asRecord(await setPowerSetting(key, value))
    if (!pageAlive) return
    toast(result.ok ? `✅ ${finiteText(key)}=${finiteText(value)}` : `❌ ${softText(result)}`)
    await loadSysBundle()
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

async function runAliasAlign() {
  if (!confirm(t('network.confirm_autobind'))) return
  const generation = beginSaving()
  try {
    const result = asRecord(await runAliasAutoBind())
    if (!pageAlive) return
    toast(result.ok ? `✅ ${finiteText(result.message, '') || t('common.ok')}` : `❌ ${finiteText(result.message, '') || t('common.fail')}`)
    await loadSysBundle()
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

async function runDiagnostics() {
  const generation = beginSaving()
  diagMsg.value = ''
  try {
    const result = asRecord(await generateDiagnostics())
    if (!pageAlive) return
    const saved = Boolean(result.saved_path)
    diagMsg.value = saved
      ? `${t('settings.diag_saved')}: ${result.saved_path}`
      : t('settings.diag_save_failed', { error: finiteText(result.save_error, '') || t('common.failed') })
    const health = asRecord(result.health)
    diagPreview.value = jsonText({
      generated_at: result.generated_at,
      hostname: result.hostname,
      platform: result.platform,
      docker: result.docker,
      management: result.management,
      other: result.other,
      vms: result.vms,
      metrics_latest: result.metrics_latest,
      health_summary: asArray(health.checks).length
        ? asArray(health.checks).slice(0, 8)
        : result.health,
    }, '', 2)
    toast(saved ? '✅ ' + t('settings.diag_done') : '❌ ' + finiteText(diagMsg.value))
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

// The pick* handlers apply the choice locally and then persist it. The persist
// used to be fire-and-forget with an empty .catch, so a server-side failure was
// invisible: the setting appeared to stick and then silently reverted on the next
// getSettings(). Report the failure instead -- the local change is still applied,
// so the message says it was not saved rather than that it did not work.
function persistUi(patch) {
  // Only leaving the page makes this failure moot; a Reload in between must
  // not hide that the appearance choice was not saved.
  putSettings({ ui: patch }).catch(e => {
    if (!pageAlive) return
    toast('❌ ' + t('appearance.save_server_failed', { error: finiteText(e.message || e) }))
  })
}

function uiThemeId() {
  return followSystem?.value ? 'system' : (theme?.value ?? theme)
}

async function pickLocale(id) {
  if (await setLocale(id)) {
    if (!pageAlive) return
    toast('✅ ' + t('appearance.saved_local'))
    persistUi({ locale: id, theme: uiThemeId(), density: density.value })
  }
}

function pickTheme(id) {
  setTheme(id)
  toast('✅ ' + t('theme.applied'))
  persistUi({ locale: locale.value, theme: uiThemeId(), density: density.value })
}

function pickFollowSystem(on) {
  setFollowSystem(on)
  toast('✅ ' + t('appearance.saved_local'))
  persistUi({ locale: locale.value, theme: on ? 'system' : theme.value, density: density.value })
}

function pickDensity(id) {
  setDensity(id)
  toast('✅ ' + t('appearance.saved_local'))
  persistUi({ locale: locale.value, theme: uiThemeId(), density: id })
}

async function syncUiToServer() {
  const generation = beginSaving()
  try {
    await putSettings({
      ui: { locale: locale.value, theme: uiThemeId(), density: density.value },
    })
    if (!pageAlive) return
    toast('✅ ' + t('appearance.saved_server'))
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

async function loadIdentity() {
  const generation = beginRead('identity')
  try {
    const next = asRecord(await getIdentity())
    if (!readCurrent('identity', generation)) return
    identity.value = next
    identityForm.value = {
      computer_name: next.computer_name || '',
      comment: next.comment || '',
      host_ip: next.host_ip_config || 'auto',
    }
    identityLoaded.value = true
    identityError.value = ''
  } catch (e) {
    if (!readCurrent('identity', generation)) return
    identityLoaded.value = false
    identityError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  }
}

async function saveIdentity() {
  // Refuse to write a form that was never populated from the server.
  if (!identityLoaded.value) {
    toast('❌ ' + t('settings.identity_load_failed'))
    return
  }
  const generation = beginSaving()
  try {
    const r = asRecord(await putIdentity({
      computer_name: identityForm.value.computer_name || null,
      comment: identityForm.value.comment,
      host_ip: identityForm.value.host_ip,
    }))
    if (!pageAlive) return
    toast('✅ ' + (finiteText(r.message, '') || t('common.save')))
    await loadIdentity()
    if (!pageAlive) return
    if (form.value && identityForm.value.host_ip) form.value.host_ip = identityForm.value.host_ip
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

async function loadDockerInfo() {
  const generation = beginRead('docker')
  try {
    const next = asRecord(await getDockerInfo())
    if (!readCurrent('docker', generation)) return
    dockerInfo.value = next
    dockerError.value = ''
  } catch (e) {
    if (!readCurrent('docker', generation)) return
    // The tab's fallback branch renders "Loading…" whenever dockerInfo is null,
    // so swallowing this left the panel claiming it was still loading forever —
    // and the Refresh button lives inside the loaded branch, so there was no way
    // to retry from the page.
    dockerError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  }
}

async function load() {
  const generation = ++loadGeneration
  try {
    // The host summary is only used for the hostname line; it does not feed the
    // settings form, so waiting for /api/settings before asking for it added a
    // whole round trip to every load of this page for no ordering reason.
    const [sRaw, hostInfo] = await Promise.all([
      getSettings(),
      getHost().catch(() => null),
    ])
    if (generation !== loadGeneration || !pageAlive) return
    const s = asRecord(sRaw)
    const auth = asRecord(s.auth)
    const notify = asRecord(s.notify)
    const thresholds = asRecord(s.thresholds)
    const aliases = asRecord(s.ip_aliases)
    const terminal = asRecord(s.terminal)
    const ollama = asRecord(s.ollama)
    host.value = hostInfo == null ? null : asRecord(hostInfo)
    form.value = {
      ...s,
      host_ip: s.host_ip_config || 'auto',
      auth: {
        enabled: !!auth.enabled,
        allow_localhost: auth.allow_localhost !== false,
        username: finiteText(auth.username, '') || 'admin',
        has_password: auth.has_password,
      },
      notify: {
        enabled: !!notify.enabled,
        include_warn: !!notify.include_warn,
        notify_resolve: notify.notify_resolve !== false,
        ha_url: finiteText(notify.ha_url, '') || 'http://localhost:8123',
        ha_service: finiteText(notify.ha_service, '') || 'notify.notify',
        ha_token: '',
        ha_webhook_url: '',
        has_token: notify.has_token,
        has_webhook: notify.has_webhook,
      },
      thresholds: {
        enabled: thresholds.enabled !== false,
        cpu_pct: thresholds.cpu_pct ?? 90,
        mem_pct: thresholds.mem_pct ?? 90,
        disk_pct: thresholds.disk_pct ?? 90,
        cooldown_sec: thresholds.cooldown_sec ?? 1800,
        // Defaults match _public_settings(); `!== false` so a server that omits the
        // key cannot read as "SMART alerts off".
        smart_enabled: thresholds.smart_enabled !== false,
        smart_temp_c: thresholds.smart_temp_c ?? 60,
        smart_wear_pct: thresholds.smart_wear_pct ?? 90,
        smart_spare_pct: thresholds.smart_spare_pct ?? 10,
      },
      adaptive: s.adaptive !== false,
      ip_aliases: {
        auto_bind: aliases.auto_bind !== false,
        prefer_wired: aliases.prefer_wired !== false,
        interval: aliases.interval ?? 60,
        ips: asArray(aliases.ips),
        netmask: finiteText(aliases.netmask, '') || '255.255.255.255',
      },
      metrics_interval: s.metrics_interval || 90,
      alert_interval: s.alert_interval || 90,
      resource_mode: s.resource_mode === 'high' ? 'high' : 'low',
      // Host shell is opt-in: default to OFF whenever the server does not
      // explicitly say it is on, so a missing field can never read as enabled.
      terminal: {
        host_enabled: terminal.host_enabled === true,
        shell: finiteText(terminal.shell, ''),
        cwd: finiteText(terminal.cwd, ''),
      },
      ollama: {
        url: finiteText(ollama.url, '') || 'http://127.0.0.1:11434',
        label: finiteText(ollama.label, ''),
      },
    }
    accountForm.value.username = form.value.auth.username
    formError.value = ''
  } catch (e) {
    if (generation !== loadGeneration || !pageAlive) return
    formError.value = finiteText(e.message || String(e), '')
    toast('❌ ' + finiteText(e.message))
  }
}

async function save() {
  const generation = beginSaving()
  try {
    const body = {
      host_ip: form.value.host_ip,
      metrics_interval: form.value.metrics_interval,
      alert_interval: form.value.alert_interval,
      resource_mode: form.value.resource_mode,
      auth: {
        enabled: form.value.auth.enabled,
        allow_localhost: form.value.auth.allow_localhost,
      },
      notify: {
        enabled: form.value.notify.enabled,
        include_warn: form.value.notify.include_warn,
        notify_resolve: form.value.notify.notify_resolve,
        ha_url: form.value.notify.ha_url,
        ha_service: form.value.notify.ha_service,
      },
      thresholds: {
        enabled: form.value.thresholds.enabled,
        cpu_pct: form.value.thresholds.cpu_pct,
        mem_pct: form.value.thresholds.mem_pct,
        disk_pct: form.value.thresholds.disk_pct,
        cooldown_sec: form.value.thresholds.cooldown_sec,
        smart_enabled: form.value.thresholds.smart_enabled,
        smart_temp_c: form.value.thresholds.smart_temp_c,
        smart_wear_pct: form.value.thresholds.smart_wear_pct,
        smart_spare_pct: form.value.thresholds.smart_spare_pct,
      },
      ui: {
        locale: locale.value,
        theme: uiThemeId(),
        density: density.value,
      },
    }
    if (form.value.notify.ha_token) body.notify.ha_token = form.value.notify.ha_token
    if (form.value.notify.ha_webhook_url) body.notify.ha_webhook_url = form.value.notify.ha_webhook_url
    await putSettings(body)
    if (!pageAlive) return
    toast('✅ ' + t('common.save'))
    await load()
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

function passwordValidation() {
  const f = accountForm.value
  if (!f.username.trim()) return t('settings.username_required')
  if (!f.currentPassword) return t('settings.current_password_required')
  if (f.newPassword.length < 10) return t('auth.password_length')
  if (f.newPassword !== f.confirmPassword) return t('auth.password_mismatch')
  return ''
}

function passwordMessage() {
  const f = accountForm.value
  if (!f.currentPassword && !f.newPassword && !f.confirmPassword) return ''
  return passwordValidation()
}

async function savePassword() {
  const error = passwordValidation()
  if (error) {
    toast('❌ ' + finiteText(error))
    return
  }
  // Rotating the password bumps the session version, which signs out every other
  // browser session. Worth confirming: the current-password field proves intent to
  // change *a* password, not that the operator expected to be logged out elsewhere.
  if (!confirm(t('settings.confirm_password_change'))) return
  const passwordGeneration = ++savingPasswordGeneration
  savingPassword.value = true
  try {
    const r = await changeAuthPassword(
      accountForm.value.username.trim(),
      accountForm.value.currentPassword,
      accountForm.value.newPassword,
    )
    if (!pageAlive) return
    form.value.auth.username = r.username
    accountForm.value = {
      username: r.username,
      currentPassword: '',
      newPassword: '',
      confirmPassword: '',
    }
    toast('✅ ' + (finiteText(r.message, '') || t('settings.password_updated')))
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    if (passwordGeneration === savingPasswordGeneration && pageAlive) savingPassword.value = false
  }
}

// ── two-factor (TOTP) ────────────────────────────────────────────────────────

async function saveAdvanced() {
  const generation = beginSaving()
  try {
    await putSettings({
      adaptive: form.value.adaptive,
      metrics_interval: form.value.metrics_interval,
      alert_interval: form.value.alert_interval,
      resource_mode: form.value.resource_mode,
      ip_aliases: {
        auto_bind: form.value.ip_aliases.auto_bind,
        prefer_wired: form.value.ip_aliases.prefer_wired,
        interval: form.value.ip_aliases.interval,
      },
    })
    if (!pageAlive) return
    toast('✅ ' + t('common.save'))
    // Disjoint targets: load() rewrites `form`/`host`, loadSysBundle() rewrites
    // `sysBundle`/`powerForm`. Neither reads what the other writes.
    await Promise.all([load(), loadSysBundle()])
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

async function saveOllama() {
  const generation = beginSaving()
  try {
    await putSettings({
      ollama: {
        url: form.value.ollama.url.trim(),
        label: form.value.ollama.label.trim(),
      },
    })
    if (!pageAlive) return
    toast('✅ ' + t('common.save'))
    await load()
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

async function saveTerminal() {
  // Turning this ON is the one settings change that grants remote code
  // execution on this Mac, so make the operator acknowledge it explicitly
  // rather than letting a stray click arm it.
  if (form.value.terminal.host_enabled && !confirm(t('settings.terminal_confirm'))) {
    return
  }
  const generation = beginSaving()
  try {
    await putSettings({
      terminal: {
        host_enabled: form.value.terminal.host_enabled,
        cwd: form.value.terminal.cwd || undefined,
      },
    })
    if (!pageAlive) return
    toast('✅ ' + t('common.save'))
    await load()
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

async function testNotify() {
  if (saving.value) return
  const generation = beginSaving()
  try {
    const r = asRecord(await apiTest())
    if (!pageAlive) return
    toast(r.ok ? '✅ ' + t('common.ok') : '❌ ' + (finiteText(r.message, '') || t('common.fail')))
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

async function forceCheck() {
  if (saving.value) return
  const generation = beginSaving()
  try {
    const r = asRecord(await forceAlertCheck())
    if (!pageAlive) return
    toast(`${t('settings.force_check')} · ${asArray(r.emitted).length}`)
  } catch (e) {
    if (!pageAlive) return
    toast('❌ ' + finiteText(e.message))
  } finally {
    endSaving(generation)
  }
}

watch(() => route.query.tab, (q) => {
  const raw = Array.isArray(q) ? q[0] : q
  applyTab(typeof raw === 'string' ? raw : '')
})

onMounted(() => {
  pageAlive = true
  load()
  loadIdentity()
  applyTab(queryTab())
  // Don't load full system bundle until a tab needs it (saves ~1.5s shell storm)
})
onUnmounted(() => {
  pageAlive = false
  loadGeneration += 1
  saveGeneration += 1
  savingPasswordGeneration += 1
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

.password-card, .launcher-card { grid-column: 1 / -1; }

.password-footer { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-top: 14px; }

.password-state { margin: 0; }

.password-state.bad { color: var(--down-text); }

@media (max-width: 640px) {
  .form-grid { grid-template-columns: 1fr; gap: 5px; }
  .form-grid label { margin-top: 5px; }
  .password-footer { flex-direction: column; align-items: stretch; }
  .password-footer button { width: 100%; }
}
</style>
