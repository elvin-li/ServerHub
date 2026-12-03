<!--
  Settings -> docker tab body. A view onto the page's state: Settings.vue loads the data and owns the
  save handlers, and provides them as the `settingsTab` context; this file renders them. Mounted as an
  async chunk the first time the tab is shown.
-->
<template>
<div>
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
</template>

<script setup>
import { inject } from 'vue'
import { injectI18n } from '../i18n'
import { finiteN, finiteText } from '../lib/finite'
import LoadFailure from './LoadFailure.vue'

const { t } = injectI18n()
const {
  dockerError,
  dockerInfo,
  loadDockerInfo,
  memGb,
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
