/**
 * The launcher, two-factor, API-key and UPS cards of Settings are async components:
 * a visitor on the Appearance tab never downloads them, each loads when its tab
 * shows, and their data survives a trip to another tab as it did when the state
 * lived in Settings.vue (a one-time API key must not vanish on a tab switch).
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { reactive } from 'vue'

vi.mock('../api/client', () => ({
  adminDisableTotp: vi.fn(),
  changeAuthPassword: vi.fn(),
  confirmTotp: vi.fn(),
  controlPanelService: vi.fn(),
  createApiKey: vi.fn(),
  disableTotp: vi.fn(),
  enrollTotp: vi.fn(),
  forceAlertCheck: vi.fn(),
  generateDiagnostics: vi.fn(),
  getDockerInfo: vi.fn(async () => ({})),
  getHost: vi.fn(async () => null),
  getIdentity: vi.fn(async () => ({ computer_name: 'x', comment: '', host_ip: 'auto' })),
  getLauncherStatus: vi.fn(async () => ({})),
  getSettings: vi.fn(async () => ({})),
  getSystemSettings: vi.fn(async () => ({})),
  getTotpStatus: vi.fn(async () => ({})),
  getUps: vi.fn(),
  getUpsShutdownPlan: vi.fn(),
  listApiKeys: vi.fn(async () => ({ keys: [] })),
  openLauncherApp: vi.fn(),
  putIdentity: vi.fn(),
  putSettings: vi.fn(),
  putUpsHalt: vi.fn(),
  putUpsSettings: vi.fn(async () => ({})),
  regenerateTotpRecovery: vi.fn(),
  revokeApiKey: vi.fn(),
  runAliasAutoBind: vi.fn(),
  runUpsShutdownDrill: vi.fn(),
  setLauncherLogin: vi.fn(),
  setPowerSetting: vi.fn(),
  testNotify: vi.fn(),
}))
vi.mock('../i18n', () => ({
  injectI18n: () => ({
    t: (key, params = {}) => Object.entries(params).reduce(
      (text, [name, value]) => text.replace(`{${name}}`, value),
      String(key),
    ),
    errText: (v) => String(v),
    locale: 'en',
    locales: [],
    setLocale: () => {},
  }),
}))
vi.mock('../theme', () => ({
  injectTheme: () => ({
    theme: 'macos', appliedTheme: 'macos', density: 'compact', themes: [], densities: [],
    followSystem: true, setTheme: () => {}, setFollowSystem: () => {}, setDensity: () => {},
  }),
}))

const route = reactive({ path: '/settings', query: {} })
vi.mock('vue-router', () => ({
  useRoute: () => route,
  useRouter: () => ({
    replace: vi.fn((loc) => {
      if (loc && typeof loc === 'object' && loc.query) route.query = { ...loc.query }
    }),
    push: vi.fn(),
  }),
}))

const {
  createApiKey, getIdentity, getLauncherStatus, getSystemSettings, getTotpStatus, getUps, getUpsShutdownPlan,
  listApiKeys, putIdentity, putUpsSettings, setPowerSetting, testNotify,
} = await import('../api/client')
const Settings = (await import('./Settings.vue')).default
await import('./Settings.preload.js')

const mounted = []
afterEach(() => { for (const w of mounted.splice(0)) w.unmount() })

function mountSettings() {
  const wrapper = mount(Settings, {
    attachTo: document.body,
    global: {
      provide: { toast: () => {} },
      stubs: { RouterLink: true, NotifyChannels: true, LoadFailure: true },
    },
  })
  mounted.push(wrapper)
  return wrapper
}

async function goTo(tab) {
  route.query = { tab }
  await flushPromises()
}

beforeEach(() => {
  vi.clearAllMocks()
  route.query = {}
  getLauncherStatus.mockResolvedValue({ panel_running: true, app_running: true })
  getTotpStatus.mockResolvedValue({ enabled: false })
  listApiKeys.mockResolvedValue({ keys: [] })
  getUps.mockResolvedValue({ present: true, settings: { shutdown: {} }, shutdown_state: { phase: 'idle' } })
  getUpsShutdownPlan.mockResolvedValue({ catalog: { stacks: [], scripts: [] } })
  getIdentity.mockResolvedValue({ computer_name: 'old-name', comment: '', host_ip_config: 'auto' })
  getSystemSettings.mockResolvedValue({ power: { settings: { sleep: 0, displaysleep: 10, disksleep: 0, womp: 1 } } })
})

describe('Settings async cards', () => {
  it('imports the four cards only through dynamic import()', () => {
    const src = readFileSync(resolve(__dirname, 'Settings.vue'), 'utf8')
    for (const name of ['SettingsLauncher', 'SettingsTwofa', 'SettingsApiKeys', 'SettingsUps']) {
      expect(src, `${name} must not be a static import`).not.toMatch(new RegExp(`^import ${name}\\b`, 'm'))
      expect(src).toMatch(new RegExp(`${name} = defineAsyncComponent\\(\\(\\) => import\\('../components/${name}\\.vue'\\)\\)`))
    }
  })

  it('renders none of them, and requests nothing for them, on the Appearance tab', async () => {
    const wrapper = mountSettings()
    await flushPromises()
    expect(wrapper.find('.launcher-card').exists()).toBe(false)
    expect(wrapper.find('.twofa-qr, .apikey-created').exists()).toBe(false)
    expect(getLauncherStatus).not.toHaveBeenCalled()
    expect(getTotpStatus).not.toHaveBeenCalled()
    expect(listApiKeys).not.toHaveBeenCalled()
    expect(getUps).not.toHaveBeenCalled()
  })

  it('loads the launcher, 2FA and API-key cards once when the panel tab opens', async () => {
    const wrapper = mountSettings()
    await flushPromises()
    await goTo('panel')
    expect(wrapper.find('.launcher-card').exists()).toBe(true)
    expect(getLauncherStatus).toHaveBeenCalledTimes(1)
    expect(getTotpStatus).toHaveBeenCalledTimes(1)
    expect(listApiKeys).toHaveBeenCalledTimes(1)
    expect(getUps).not.toHaveBeenCalled()
  })

  it('keeps a just-created API key on screen across a tab switch, and refreshes the list', async () => {
    createApiKey.mockResolvedValue({ key: 'sk-plaintext-once', record: { id: 'k1', name: 'ci', role: 'member' } })
    const wrapper = mountSettings()
    await flushPromises()
    await goTo('panel')
    const nameInput = wrapper.findAll('input').find((i) => i.attributes('aria-label') === 'common.name')
    expect(nameInput, 'API key name input').toBeTruthy()
    await nameInput.setValue('ci')
    await wrapper.findAll('button').find((b) => b.text() === 'apikeys.create').trigger('click')
    await flushPromises()
    expect(createApiKey).toHaveBeenCalled()
    expect(wrapper.find('.apikey-created').text()).toContain('sk-plaintext-once')

    await goTo('appearance')
    expect(wrapper.find('.apikey-created').exists()).toBe(false)
    await goTo('panel')
    expect(wrapper.find('.apikey-created').text()).toContain('sk-plaintext-once')
    // mount, the reload after creating the key, and the card mounting again
    expect(listApiKeys).toHaveBeenCalledTimes(3)
  })

  it('reloads the UPS card each time the notify tab opens', async () => {
    const wrapper = mountSettings()
    await flushPromises()
    await goTo('notify')
    expect(getUps).toHaveBeenCalledTimes(1)
    await goTo('appearance')
    await goTo('notify')
    expect(getUps).toHaveBeenCalledTimes(2)
  })

  it('blocks the UPS save while another Settings save is in flight (shared saving flag)', async () => {
    let finish
    testNotify.mockReturnValue(new Promise((resolveNotify) => { finish = resolveNotify }))
    const wrapper = mountSettings()
    await flushPromises()
    await goTo('notify')
    const save = () => wrapper.findAll('button').find((b) => b.text() === 'common.save' && b.classes().includes('primary')
      && wrapper.find('.ups-pick-row, .card').exists() && b.element.closest('.card')?.querySelector('h2')?.textContent === 'settings.ups_alerts')
    expect(save(), 'UPS save button').toBeTruthy()
    expect(save().attributes('disabled')).toBeUndefined()
    await wrapper.findAll('button').find((b) => b.text() === 'settings.test_notify').trigger('click')
    expect(save().attributes('disabled')).toBeDefined()
    finish({ ok: true })
    await flushPromises()
    expect(save().attributes('disabled')).toBeUndefined()
    expect(putUpsSettings).not.toHaveBeenCalled()
  })

  it('imports every tab body only through dynamic import()', () => {
    const src = readFileSync(resolve(__dirname, 'Settings.vue'), 'utf8')
    for (const name of ['Identity', 'Docker', 'Vms', 'Datetime', 'Power', 'Disk', 'Network', 'Shares',
      'Scheduler', 'Access', 'Advanced', 'Diagnostics']) {
      const tab = `SettingsTab${name}`
      expect(src, `${tab} must not be a static import`).not.toMatch(new RegExp(`^import ${tab}\\b`, 'm'))
      expect(src).toMatch(new RegExp(`${tab} = defineAsyncComponent\\(\\(\\) => import\\('../components/${tab}\\.vue'\\)\\)`))
    }
  })

  it('renders a tab body from the page state: Power applies an edited value through the page handler', async () => {
    setPowerSetting.mockResolvedValue({ ok: true })
    const wrapper = mountSettings()
    await flushPromises()
    expect(getSystemSettings).not.toHaveBeenCalled()
    await goTo('power')
    expect(getSystemSettings).toHaveBeenCalledTimes(1)
    const sleep = wrapper.find('input[aria-label="settings.sleep"]')
    expect(sleep.exists()).toBe(true)
    await sleep.setValue('30')
    await sleep.element.closest('div').querySelector('button.tiny').click()
    await flushPromises()
    expect(setPowerSetting).toHaveBeenCalledWith('sleep', 30)
  })

  it('Identity tab edits and saves through the page handler', async () => {
    putIdentity.mockResolvedValue({ message: 'saved' })
    const wrapper = mountSettings()
    await flushPromises()
    await goTo('identity')
    const name = wrapper.find('input[aria-label="settings.computer_name"]')
    expect(name.element.value).toBe('old-name')
    await name.setValue('new-name')
    await wrapper.findAll('button').find((b) => b.text() === 'settings.save_identity').trigger('click')
    await flushPromises()
    expect(putIdentity).toHaveBeenCalledWith(expect.objectContaining({ computer_name: 'new-name' }))
  })
})
