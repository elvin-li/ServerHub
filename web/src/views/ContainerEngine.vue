<template>
  <div>
    <AppleContainers v-if="engine === 'apple'" />
    <DockerContainers v-else-if="engine === 'docker'" />
    <p v-else class="placeholder">{{ t('common.loading') }}</p>
  </div>
</template>

<script setup>
import { defineAsyncComponent, inject } from 'vue'
import { injectI18n } from '../i18n/index.js'

const { t } = injectI18n()
const engine = inject('containerEngine', 'docker')
const AppleContainers = defineAsyncComponent(() => import('./AppleContainers.vue'))
const DockerContainers = defineAsyncComponent(() => import('./Containers.vue'))
</script>
