/**
 * An action that replaces the open app's detail record (the autostart switch,
 * a Cloudflare refresh) must not pull focus off the control the user is on.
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
vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key, p) => (p?.name ? `${key}:${p.name}` : key) }),
}))
vi.mock('vue-router', () => ({ useRouter: () => ({ push: vi.fn() }) }))

import Apps from './Apps.vue'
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
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

describe('Apps detail drawer focus', () => {
  it('keeps focus on the autostart switch after the record is replaced', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true))
    const wrapper = mount(Apps, {
      attachTo: document.body,
      global: { provide: { toast: vi.fn() }, stubs: { SkeletonLoader: true, LoadFailure: true, 'router-link': true } },
    })
    await flushPromises()
    await wrapper.find('tbody tr').trigger('click')
    await flushPromises()
    const aside = wrapper.find('aside.drawer')
    expect(aside.exists()).toBe(true)
    expect(aside.element.contains(document.activeElement)).toBe(true)

    const sw = wrapper.find('.auto-toggle .mac-switch')
    sw.element.focus()
    await sw.trigger('click')
    await flushPromises()
    expect(wrapper.find('.auto-toggle .mac-switch').attributes('aria-checked')).toBe('true')
    expect(document.activeElement).toBe(wrapper.find('.auto-toggle .mac-switch').element)
    wrapper.unmount()
  })
})
