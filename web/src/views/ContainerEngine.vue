<template>
  <div>
    <AppleContainers v-if="engine === 'apple'" />
    <DockerContainers v-else-if="engine === 'docker'" />
    <LoadFailure v-else-if="loadError" :detail="loadError" :retry="probeEngine" :busy="probing" />
    <p v-else class="placeholder" role="status">{{ t('common.loading') }}</p>
  </div>
</template>

<script setup>
import { computed, defineAsyncComponent, inject, onMounted, onUnmounted, ref, unref } from 'vue'
import { getStatus } from '../api/client'
import { injectI18n } from '../i18n/index.js'
import { finiteText } from '../lib/finite.js'
import LoadFailure from '../components/LoadFailure.vue'

const { t } = injectI18n()
const injectedEngine = inject('containerEngine', 'docker')
const fallbackEngine = ref(null)
const loadError = ref('')
const probing = ref(false)
let alive = true

const engine = computed(() => unref(injectedEngine) || fallbackEngine.value)

async function probeEngine() {
  if (engine.value || probing.value) return
  probing.value = true
  loadError.value = ''
  try {
    const s = await getStatus()
    if (!alive) return
    fallbackEngine.value = s?.container_engine || 'docker'
  } catch (e) {
    if (!alive) return
    loadError.value = finiteText(e?.message || String(e), '')
  } finally {
    if (alive) probing.value = false
  }
}

onMounted(() => {
  alive = true
  if (!engine.value) void probeEngine()
})
onUnmounted(() => {
  alive = false
})

const AppleContainers = defineAsyncComponent(() => import('./AppleContainers.vue'))
const DockerContainers = defineAsyncComponent(() => import('./Containers.vue'))
</script>
