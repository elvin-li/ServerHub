/**
 * An install result carries `message_key` + `params` (hub/msg_i18n.py
 * `text_keys`). The install log shows the dictionary text in the panel language
 * and the English `message` for an unknown or absent key.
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
vi.mock('vue-router', () => ({
  useRouter: () => ({ push: vi.fn() }),
}))

import Apps from './Apps.vue'
import '../components/AppsInstallModal.vue'
const { setLocale } = await import('../i18n/index.js')

const TEMPLATE = {
  id: 'filebrowser', name: 'FileBrowser', kind: 'native', installed: false, featured: false,
  category: 'other', desc: 'demo', notes: '', tags: [], ports: [], images: [], vars: [],
  first_run_credentials: '', compose_warnings: [], source: 'builtin', builtin_available: true,
}

async function install(locale, result) {
  await setLocale('en')
  await setLocale(locale)
  api.installCatalog.mockResolvedValue(result)
  const wrapper = mount(Apps, {
    global: {
      provide: { toast: vi.fn() },
      stubs: { SkeletonLoader: true, LoadFailure: true, 'router-link': true },
    },
  })
  await flushPromises()
  await wrapper.findAll('.tabs button')[2].trigger('click')
  await flushPromises()
  await wrapper.find('.app-card button.primary').trigger('click')
  await flushPromises()
  await wrapper.find('.modal .app-actions button.primary').trigger('click')
  await flushPromises()
  return wrapper
}

beforeEach(() => {
  vi.clearAllMocks()
  api.getManagedApps.mockResolvedValue({ items: [], counts: null })
  api.getAutostartApps.mockResolvedValue({ items: [], counts: null, groups: [] })
  api.getStacks.mockResolvedValue({ stacks: [], jobs: [] })
  api.getCatalog.mockResolvedValue({ templates: [TEMPLATE], categories: [], counts: {}, total: 1, installed: 0 })
  vi.spyOn(window, 'confirm').mockReturnValue(true)
})

afterEach(async () => {
  await setLocale('en')
})

const RESULT = {
  ok: true,
  message: 'FileBrowser is ready\nplist /x.plist',
  message_key: 'bemsg.nc_filebrowser_ready',
  params: { output: 'plist /x.plist' },
  path: '/tmp/fb',
}

describe('install result message', () => {
  it('shows the English message word for word in en', async () => {
    const wrapper = await install('en', RESULT)
    expect(wrapper.find('.modal').text()).toContain('FileBrowser is ready')
    wrapper.unmount()
  })

  it('shows the dictionary text in zh-CN and ja, with the tool output kept', async () => {
    for (const [locale, text] of [['zh-CN', 'FileBrowser 已就绪'], ['ja', 'FileBrowser の準備ができました']]) {
      const wrapper = await install(locale, RESULT)
      const shown = wrapper.find('.modal').text()
      expect(shown).toContain(text)
      expect(shown).toContain('plist /x.plist')
      expect(shown).not.toContain('FileBrowser is ready')
      wrapper.unmount()
    }
  })

  it('falls back to the English text for an unknown key', async () => {
    const wrapper = await install('zh-CN', { ...RESULT, message_key: 'bemsg.no_such_entry' })
    expect(wrapper.find('.modal').text()).toContain('FileBrowser is ready')
    wrapper.unmount()
  })
})
