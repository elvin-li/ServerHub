/**
 * Opening an app's detail drawer cleared the page-wide busy flag when its
 * read finished, even while a slow start/stop/uninstall on another row was
 * still running. Every action button came back enabled mid-action, so the
 * same slow action could be fired twice.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  checkCatalogRemoteUpdates: vi.fn(),
  createCloudflareTunnel: vi.fn(),
  deleteAppCredential: vi.fn(),
  getAppCredential: vi.fn(),
  getAutostartApps: vi.fn(),
  getCatalog: vi.fn(),
  getCatalogRemote: vi.fn(),
  getCloudflareStatus: vi.fn(),
  getManagedAppDetail: vi.fn(),
  getManagedAppLogs: vi.fn(),
  getManagedApps: vi.fn(),
  getStackJob: vi.fn(),
  getStacks: vi.fn(),
  installCatalog: vi.fn(),
  manageApp: vi.fn(),
  pollCloudflareLogin: vi.fn(),
  restartCloudflare: vi.fn(),
  restoreCatalogBuiltin: vi.fn(),
  routeCloudflareDns: vi.fn(),
  runAppAutostartNow: vi.fn(),
  runStack: vi.fn(),
  saveAppCredential: vi.fn(),
  setAppAutostart: vi.fn(),
  setCatalogRemoteSource: vi.fn(),
  setDockerAutostartPolicy: vi.fn(),
  startCloudflareLogin: vi.fn(),
  startCloudflareToken: vi.fn(),
  startCloudflareTunnel: vi.fn(),
  stopCloudflare: vi.fn(),
  uninstallCatalog: vi.fn(),
}))

vi.mock('../api/client', () => api)
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key, p) => (p?.name ? `${key}:${p.name}` : key) }),
}))
vi.mock('vue-router', () => ({ useRouter: () => ({ push: vi.fn() }) }))

import Apps from './Apps.vue'

const OTHER = {
  id: 'native:native-pg', source_id: 'native-pg', kind: 'native', name: 'Postgres',
  state: 'ok', installed: true, actions: ['detail', 'stop'],
}
const ITEM = {
  id: 'native:native-redis', source_id: 'native-redis', kind: 'native', name: 'Redis',
  state: 'ok', installed: true, autostart: false, autostart_id: 'brew:redis', actions: ['detail'],
}

beforeEach(() => {
  for (const fn of Object.values(api)) {
    if (typeof fn?.mockReset === 'function') fn.mockResolvedValue({})
  }
  api.getManagedApps.mockResolvedValue({ items: [OTHER, ITEM], counts: null })
  api.getCatalog.mockResolvedValue({ templates: [] })
  api.getStacks.mockResolvedValue({ stacks: [], jobs: [] })
  api.getManagedAppDetail.mockResolvedValue({ id: ITEM.id, kind: 'native', name: 'Redis', source_id: 'native-redis' })
  api.setAppAutostart.mockResolvedValue({ ok: true })
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

describe('Apps busy flag vs detail drawer', () => {
  it('keeps action buttons disabled while another action is still running', async () => {
    vi.stubGlobal('confirm', () => true)
    let finishStop
    api.manageApp.mockImplementation(() => new Promise((resolve) => { finishStop = resolve }))
    const wrapper = mount(Apps, {
      global: { provide: { toast: vi.fn() }, stubs: { SkeletonLoader: true, LoadFailure: true, 'router-link': true } },
    })
    await flushPromises()
    const rows = () => wrapper.findAll('tbody tr')
    const stopButton = () => rows()[0].findAll('button').find((b) => b.text() === 'apps.act_stop')
    await stopButton().trigger('click')
    expect(api.manageApp).toHaveBeenCalledWith('native:native-pg', 'stop')
    expect(stopButton().attributes('disabled')).toBeDefined()

    // Open the other app's drawer; its read answers while the stop runs.
    await rows()[1].trigger('click')
    await flushPromises()
    expect(stopButton().attributes('disabled')).toBeDefined()

    finishStop({ ok: true })
    await flushPromises()
    expect(stopButton().attributes('disabled')).toBeUndefined()
    wrapper.unmount()
  })
})
