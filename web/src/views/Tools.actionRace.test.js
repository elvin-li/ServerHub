/**
 * Tools actions vs tab reloads: switching tabs (or Refresh) runs reload(), which
 * bumps the read generation. Actions must not compare against it, or a prune /
 * diagnostics bundle / ping running across a tab switch loses its result, and the
 * reload's finally re-enables the action buttons while the action still runs.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  flushDns: vi.fn(),
  generateDiagnostics: vi.fn(),
  getDockerContainerSizes: vi.fn(),
  getDockerDiskUsage: vi.fn(),
  getListeningPorts: vi.fn(),
  getScheduler: vi.fn(),
  getSystemDiagnostics: vi.fn(),
  getSystemProcesses: vi.fn(),
  getSystemScheduler: vi.fn(),
  getToolsAbout: vi.fn(),
  getToolsAgents: vi.fn(),
  getToolsCatalog: vi.fn(),
  getToolsHardware: vi.fn(),
  getToolsSyslog: vi.fn(),
  getToolsUpdates: vi.fn(),
  applyServerHubUpdate: vi.fn(),
  applyBrewUpgrade: vi.fn(),
  getMaintenanceLog: vi.fn(),
  lookupDns: vi.fn(),
  pingHost: vi.fn(),
  pruneDocker: vi.fn(),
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

function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

function mountTools(toast) {
  return mount(Tools, {
    global: {
      provide: { toast },
      stubs: { RouterLink: { template: '<a><slot /></a>' }, SkeletonLoader: true, LoadFailure: true },
    },
  })
}

function tabButton(wrapper, id) {
  return wrapper.findAll('.tabs button').find((b) => b.text() === `tools.tab_${id}`)
}

beforeEach(() => {
  api.getToolsCatalog.mockResolvedValue({ tiles: [] })
  api.getDockerDiskUsage.mockResolvedValue({ engine_up: true })
  api.getDockerContainerSizes.mockResolvedValue({ containers: [] })
  api.getSystemDiagnostics.mockResolvedValue({})
  api.getListeningPorts.mockResolvedValue({ ports: [] })
  vi.spyOn(window, 'confirm').mockReturnValue(true)
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.clearAllMocks()
})

describe('Tools actions survive a tab reload', () => {
  it('keeps a prune result and its disabled buttons across a tab switch', async () => {
    const toast = vi.fn()
    const wrapper = mountTools(toast)
    await flushPromises()
    await tabButton(wrapper, 'docker').trigger('click')
    await flushPromises()

    const prune = deferred()
    api.pruneDocker.mockReturnValue(prune.promise)
    const pruneBtn = () => wrapper.findAll('button').find((b) => b.text() === 'tools.prune_dangling')
    await pruneBtn().trigger('click')
    expect(api.pruneDocker).toHaveBeenCalledTimes(1)

    await tabButton(wrapper, 'home').trigger('click')
    await flushPromises()
    await tabButton(wrapper, 'docker').trigger('click')
    await flushPromises()
    // The reloads above finished while the prune is still running.
    expect(pruneBtn().attributes('disabled')).toBeDefined()

    prune.resolve({ ok: true, message: 'freed 1 GB' })
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('✅ freed 1 GB')
    expect(wrapper.text()).toContain('freed 1 GB')
    expect(pruneBtn().attributes('disabled')).toBeUndefined()
    wrapper.unmount()
  })

  it('reports a diagnostics bundle finished after a tab switch', async () => {
    const toast = vi.fn()
    const wrapper = mountTools(toast)
    await flushPromises()
    await tabButton(wrapper, 'diag').trigger('click')
    await flushPromises()

    const gen = deferred()
    api.generateDiagnostics.mockReturnValue(gen.promise)
    await wrapper.findAll('button').find((b) => b.text() === 'tools.gen_diag').trigger('click')
    await tabButton(wrapper, 'net').trigger('click')
    await flushPromises()

    gen.resolve({ saved_path: '/x/diag.zip' })
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('✅ tools.diag_done')
    wrapper.unmount()
  })

  it('drops an action reply that lands after unmount', async () => {
    const toast = vi.fn()
    const wrapper = mountTools(toast)
    await flushPromises()
    await tabButton(wrapper, 'net').trigger('click')
    await flushPromises()
    const ping = deferred()
    api.pingHost.mockReturnValue(ping.promise)
    await wrapper.findAll('button').find((b) => b.text() === 'Ping').trigger('click')
    wrapper.unmount()
    ping.resolve({ ok: true, output: 'pong' })
    await flushPromises()
    expect(toast).not.toHaveBeenCalled()
  })
})

describe('Tools syslog filter reads', () => {
  it('shows the reply for the last selected level, not a slower older one', async () => {
    const wrapper = mountTools(vi.fn())
    await flushPromises()
    const first = deferred()
    api.getToolsSyslog.mockResolvedValueOnce({ lines: ['initial'] })
    await tabButton(wrapper, 'syslog').trigger('click')
    await flushPromises()

    const second = deferred()
    api.getToolsSyslog.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise)
    const level = wrapper.findAll('select')[0]
    await level.setValue('fault')
    await level.setValue('all')
    second.resolve({ lines: ['info line'] })
    await flushPromises()
    first.resolve({ lines: ['warning line'] })
    await flushPromises()
    expect(wrapper.text()).toContain('info line')
    expect(wrapper.text()).not.toContain('warning line')
    wrapper.unmount()
  })
})
