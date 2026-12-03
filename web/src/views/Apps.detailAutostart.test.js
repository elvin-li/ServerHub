/**
 * The app detail drawer's autostart switch, for apps whose autostart lives in
 * the Autostart registry (`autostart_id`, e.g. brew:redis). That path handed
 * setAutostartItem an object without the app's name and returned before the
 * drawer state was updated, so the confirm and the toast named "—" and the
 * drawer switch snapped back to its old position after a successful change.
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
// The dialog is an async chunk in Apps.vue; loading it up front lets flushPromises() settle it.
import '../components/AppsDetailDrawer.vue'

const ITEM = {
  id: 'native:native-redis', source_id: 'native-redis', kind: 'native', name: 'Redis',
  state: 'ok', installed: true, autostart: false, autostart_id: 'brew:redis', actions: ['detail'],
}

beforeEach(() => {
  for (const fn of Object.values(api)) {
    if (typeof fn?.mockReset === 'function') fn.mockResolvedValue({})
  }
  api.getManagedApps.mockResolvedValue({ items: [ITEM], counts: null })
  api.getCatalog.mockResolvedValue({ templates: [] })
  api.getStacks.mockResolvedValue({ stacks: [], jobs: [] })
  api.getManagedAppDetail.mockResolvedValue({ id: ITEM.id, kind: 'native', name: 'Redis', source_id: 'native-redis' })
  api.setAppAutostart.mockResolvedValue({ ok: true })
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

describe('Apps detail drawer autostart switch', () => {
  it('names the app and keeps the new state after a registry-backed change', async () => {
    const confirmSpy = vi.fn(() => true)
    vi.stubGlobal('confirm', confirmSpy)
    const toast = vi.fn()
    const wrapper = mount(Apps, {
      global: { provide: { toast }, stubs: { SkeletonLoader: true, LoadFailure: true, 'router-link': true } },
    })
    await flushPromises()
    await wrapper.find('tbody tr').trigger('click')
    await flushPromises()

    const sw = () => wrapper.find('.auto-toggle .mac-switch')
    expect(sw().attributes('aria-checked')).toBe('false')
    await sw().trigger('click')
    await flushPromises()

    expect(api.setAppAutostart).toHaveBeenCalledWith('brew:redis', true)
    expect(confirmSpy).toHaveBeenCalledWith('apps.confirm_autostart_on:Redis')
    expect(toast.mock.calls.map((c) => c[0]).join('\n')).toContain('Redis')
    expect(sw().attributes('aria-checked')).toBe('true')
    wrapper.unmount()
  })
})
