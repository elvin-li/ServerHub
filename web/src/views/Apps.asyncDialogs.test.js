/**
 * The detail drawer, the install dialog and the remote-catalog dialog are async
 * components of Apps.vue: a visitor who only reads the lists never downloads
 * them. These tests pin that boundary and that each dialog behaves as it did
 * when it lived in the page's own template (state stays in Apps.vue, Escape and
 * the backdrop close it, edits and clicks reach the page's handlers).
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { beforeEach, describe, expect, it, vi } from 'vitest'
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
  injectI18n: () => ({ t: (key) => key }),
}))
vi.mock('vue-router', () => ({ useRouter: () => ({ push: vi.fn() }) }))

import Apps from './Apps.vue'
// Loading the chunks up front lets flushPromises() settle the async wrappers.
import '../components/AppsDetailDrawer.vue'
import '../components/AppsInstallModal.vue'
import '../components/AppsRemoteModal.vue'

const ITEM = {
  id: 'docker:redis', source_id: 'redis', kind: 'docker', name: 'Redis',
  state: 'ok', installed: true, autostart: false, actions: ['detail', 'stop'],
}
const TPL = {
  id: 'demo', name: 'Demo', kind: 'docker', installed: false, featured: false, category: 'other',
  desc: 'demo', notes: '', tags: [], ports: [], images: [], first_run_credentials: '',
  compose_warnings: [], source: 'builtin',
  vars: [{ name: 'PORT', label: 'Port', default: '8080' }, { name: 'PASS', label: 'Password', secret: true, default: '' }],
}

function mountApps(toast = vi.fn()) {
  return mount(Apps, {
    attachTo: document.body,
    global: {
      provide: { toast },
      stubs: { SkeletonLoader: true, LoadFailure: true, 'router-link': true },
    },
  })
}

function escape() {
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
}

beforeEach(() => {
  vi.clearAllMocks()
  for (const name of ['getManagedApps', 'getCatalog', 'getStacks', 'getAutostartApps', 'getCatalogRemote',
    'getManagedAppDetail', 'getAppCredential', 'installCatalog', 'setCatalogRemoteSource']) api[name].mockReset()
  api.getManagedApps.mockResolvedValue({ items: [ITEM], counts: null })
  api.getAutostartApps.mockResolvedValue({ items: [], counts: null, groups: [] })
  api.getStacks.mockResolvedValue({ stacks: [], jobs: [] })
  api.getCatalog.mockResolvedValue({ templates: [TPL], categories: [], counts: {}, total: 1, installed: 0 })
  api.getCatalogRemote.mockResolvedValue({ configured: false, url: '', overrides: [] })
  api.getManagedAppDetail.mockResolvedValue({ id: ITEM.id, kind: 'docker', name: 'Redis', state: 'ok', source_id: 'redis' })
  api.getAppCredential.mockResolvedValue({})
  api.installCatalog.mockResolvedValue({ ok: true, message: 'done' })
  api.setCatalogRemoteSource.mockResolvedValue({})
  vi.spyOn(window, 'confirm').mockReturnValue(true)
})

describe('Apps async dialog boundary', () => {
  it('imports the drawer and both dialogs only through dynamic import()', () => {
    const src = readFileSync(resolve(__dirname, 'Apps.vue'), 'utf8')
    for (const name of ['AppsDetailDrawer', 'AppsInstallModal', 'AppsRemoteModal']) {
      expect(src, `${name} must not be a static import`).not.toMatch(new RegExp(`^import ${name}\\b`, 'm'))
      expect(src).toMatch(new RegExp(`import\\('../components/${name}\\.vue'\\)`))
      expect(src).toMatch(new RegExp(`${name} = defineAsyncComponent\\(`))
    }
  })

  it('renders none of them while the lists are showing', async () => {
    const wrapper = mountApps()
    await flushPromises()
    expect(wrapper.find('.drawer').exists()).toBe(false)
    expect(wrapper.find('.install-modal').exists()).toBe(false)
    expect(wrapper.findAll('[role="dialog"]')).toHaveLength(0)
    wrapper.unmount()
  })
})

describe('detail drawer', () => {
  it('opens from a row with the app detail, closes on Escape and on the backdrop', async () => {
    const wrapper = mountApps()
    await flushPromises()
    await wrapper.find('tbody tr').trigger('click')
    await flushPromises()
    expect(api.getManagedAppDetail).toHaveBeenCalledWith(ITEM.id)
    expect(wrapper.find('.drawer #apps-detail-title').text()).toBe('Redis')

    escape()
    await flushPromises()
    expect(wrapper.find('.drawer').exists()).toBe(false)

    await wrapper.find('tbody tr').trigger('click')
    await flushPromises()
    expect(wrapper.find('.drawer').exists()).toBe(true)
    await wrapper.find('.drawer-bg').trigger('click')
    await flushPromises()
    expect(wrapper.find('.drawer').exists()).toBe(false)
    wrapper.unmount()
  })

  it('sends its action buttons through the page handlers (stop asks for confirmation)', async () => {
    api.manageApp.mockResolvedValue({ ok: true })
    const wrapper = mountApps()
    await flushPromises()
    await wrapper.find('tbody tr').trigger('click')
    await flushPromises()
    const stop = wrapper.findAll('.drawer-actions button').find((b) => b.text() === 'apps.act_stop')
    expect(stop, 'drawer has a stop button').toBeTruthy()
    await stop.trigger('click')
    await flushPromises()
    expect(window.confirm).toHaveBeenCalled()
    expect(api.manageApp).toHaveBeenCalledWith(ITEM.id, 'stop')
    wrapper.unmount()
  })
})

describe('install dialog', () => {
  async function openInstall(wrapper) {
    await wrapper.findAll('.tabs button')[2].trigger('click')
    await flushPromises()
    await wrapper.find('.app-card button.primary').trigger('click')
    await flushPromises()
  }

  it('shows the template, sends edited variables and closes on Escape', async () => {
    const wrapper = mountApps()
    await flushPromises()
    await openInstall(wrapper)
    const inputs = wrapper.findAll('.install-modal .form-field input')
    expect(inputs).toHaveLength(2)
    expect(inputs[0].element.value).toBe('8080')
    expect(inputs[1].attributes('type')).toBe('password')

    await inputs[0].setValue('9090')
    await wrapper.find('.install-modal .app-actions button.primary').trigger('click')
    await flushPromises()
    expect(api.installCatalog).toHaveBeenCalledWith('demo', { PORT: '9090', PASS: '' })
    expect(wrapper.find('.install-modal .install-log').text()).toContain('done')

    escape()
    await flushPromises()
    expect(wrapper.find('.install-modal').exists()).toBe(false)
    wrapper.unmount()
  })

  it('closes from the Cancel button and the backdrop without installing', async () => {
    const wrapper = mountApps()
    await flushPromises()
    await openInstall(wrapper)
    await wrapper.findAll('.install-modal .app-actions button')[1].trigger('click')
    await flushPromises()
    expect(wrapper.find('.install-modal').exists()).toBe(false)

    await openInstall(wrapper)
    await wrapper.find('.modal-bg').trigger('click')
    await flushPromises()
    expect(wrapper.find('.install-modal').exists()).toBe(false)
    expect(api.installCatalog).not.toHaveBeenCalled()
    wrapper.unmount()
  })
})

describe('remote catalog dialog', () => {
  async function openRemote(wrapper) {
    await wrapper.findAll('.tabs button')[2].trigger('click')
    await flushPromises()
    const open = wrapper.findAll('.apps-toolbar button').find((b) => b.text() === 'catalog_remote.title')
    expect(open, 'toolbar has the remote catalog button').toBeTruthy()
    await open.trigger('click')
    await flushPromises()
  }

  it('loads the source on open, saves the trimmed URL and closes on Escape', async () => {
    api.getCatalogRemote.mockResolvedValue({ configured: true, url: 'https://old.example/x.json', overrides: [] })
    const toast = vi.fn()
    const wrapper = mountApps(toast)
    await flushPromises()
    await openRemote(wrapper)
    expect(api.getCatalogRemote).toHaveBeenCalledTimes(1)
    const input = wrapper.find('.install-modal input[type="text"]')
    expect(input.element.value).toBe('https://old.example/x.json')

    await input.setValue('  https://new.example/y.json  ')
    const save = wrapper.findAll('.install-modal button').find((b) => b.text() === 'catalog_remote.save')
    await save.trigger('click')
    await flushPromises()
    expect(api.setCatalogRemoteSource).toHaveBeenCalledWith('https://new.example/y.json')

    escape()
    await flushPromises()
    expect(wrapper.find('.install-modal').exists()).toBe(false)
    wrapper.unmount()
  })

  it('lists built-in overrides and restores one through the page handler', async () => {
    api.getCatalogRemote.mockResolvedValue({ configured: true, url: 'u', overrides: [{ id: 'redis', version: '2' }] })
    api.restoreCatalogBuiltin.mockResolvedValue({})
    const wrapper = mountApps()
    await flushPromises()
    await openRemote(wrapper)
    expect(wrapper.find('.install-modal .mini-table').text()).toContain('redis')
    await wrapper.find('.install-modal .mini-table button').trigger('click')
    await flushPromises()
    expect(window.confirm).toHaveBeenCalled()
    expect(api.restoreCatalogBuiltin).toHaveBeenCalledWith('redis')
    wrapper.unmount()
  })
})
