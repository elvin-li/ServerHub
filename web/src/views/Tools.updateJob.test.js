/**
 * The toast for an update job names the phase it is announcing: "started" when
 * the job is accepted, "finished" when the job ends with rc 0.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

import en from '../i18n/en.js'
import ja from '../i18n/ja.js'
import zhCN from '../i18n/zh-CN.js'

const api = vi.hoisted(() => ({
  getDockerContainerSizes: vi.fn(),
  getDockerDiskUsage: vi.fn(),
  getListeningPorts: vi.fn(),
  getSystemDiagnostics: vi.fn(),
  getToolsCatalog: vi.fn(),
  getToolsUpdates: vi.fn(),
  applyServerHubUpdate: vi.fn(),
  applyBrewUpgrade: vi.fn(),
  getMaintenanceLog: vi.fn(),
}))

vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key) => key }),
}))
vi.mock('vue-router', () => ({
  useRouter: () => ({ push: vi.fn() }),
  useRoute: () => ({ query: {} }),
}))

import Tools from './Tools.vue'

function mountTools(toast) {
  return mount(Tools, {
    global: {
      provide: { toast },
      stubs: { RouterLink: { template: '<a><slot /></a>' }, SkeletonLoader: true, LoadFailure: true },
    },
  })
}

beforeEach(() => {
  api.getToolsCatalog.mockResolvedValue({ tiles: [] })
  api.getDockerDiskUsage.mockResolvedValue({ engine_up: true })
  api.getDockerContainerSizes.mockResolvedValue({ containers: [] })
  api.getSystemDiagnostics.mockResolvedValue({})
  api.getListeningPorts.mockResolvedValue({ ports: [] })
  api.getToolsUpdates.mockResolvedValue({
    github: { ok: true, current: '1', latest: '2', update_available: true },
    brew: { count: 1, outdated: ['wget'] },
  })
  vi.spyOn(window, 'confirm').mockReturnValue(true)
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.clearAllMocks()
})

async function openUpdates(toast) {
  const wrapper = mountTools(toast)
  await flushPromises()
  await wrapper.findAll('.tabs button').find((b) => b.text() === 'tools.tab_updates').trigger('click')
  await flushPromises()
  return wrapper
}

describe('Tools update job toasts', () => {
  it('says started when the job is accepted and finished when it ends with rc 0', async () => {
    const toast = vi.fn()
    api.applyBrewUpgrade.mockResolvedValue({ job_id: 'j1' })
    api.getMaintenanceLog.mockResolvedValue({ running: false, rc: 0, log: 'done' })
    const wrapper = await openUpdates(toast)
    await wrapper.findAll('button').find((b) => b.text() === 'tools.brew_upgrade').trigger('click')
    await flushPromises()
    expect(toast.mock.calls.map((c) => c[0])).toEqual([
      '🚀 tools.apply_started',
      '✅ tools.apply_finished',
    ])
    wrapper.unmount()
  })

  it('keeps the rc toast when the job fails', async () => {
    const toast = vi.fn()
    api.applyServerHubUpdate.mockResolvedValue({ job_id: 'j2' })
    api.getMaintenanceLog.mockResolvedValue({ running: false, rc: 3, log: 'boom' })
    const wrapper = await openUpdates(toast)
    await wrapper.findAll('button').find((b) => b.text() === 'tools.apply_update').trigger('click')
    await flushPromises()
    expect(toast.mock.calls.map((c) => c[0])).toEqual(['🚀 tools.apply_started', '❌ rc 3'])
    wrapper.unmount()
  })

  it('has a finished wording in every locale, distinct from the started one', () => {
    for (const dict of [en, ja, zhCN]) {
      expect(typeof dict.tools.apply_finished).toBe('string')
      expect(dict.tools.apply_finished).not.toBe(dict.tools.apply_started)
    }
  })
})
