/**
 * A Settings card is unmounted while its tab is not showing (L38), but its data
 * lives on in `settingsRetained`. A write the operator started on a card must
 * still land after a switch to another Settings tab, as it did when the cards
 * lived in Settings.vue: a one-time API key or a fresh set of 2FA recovery codes
 * that the server already created must not be thrown away, and a save must still
 * say whether it worked. Leaving Settings altogether still drops the reply.
 */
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
  confirmTotp, createApiKey, getIdentity, getLauncherStatus, getSystemSettings, getTotpStatus, getUps, getUpsShutdownPlan,
  listApiKeys, putUpsSettings, regenerateTotpRecovery,
} = await import('../api/client')
const Settings = (await import('./Settings.vue')).default
await import('./Settings.preload.js')

const mounted = []
afterEach(() => { for (const w of mounted.splice(0)) w.unmount() })

function mountSettings(toast) {
  const wrapper = mount(Settings, {
    attachTo: document.body,
    global: {
      provide: { toast },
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

function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

const button = (wrapper, text) => wrapper.findAll('button').find((b) => b.text() === text)

beforeEach(() => {
  vi.clearAllMocks()
  route.query = {}
  vi.spyOn(window, 'confirm').mockReturnValue(true)
  getLauncherStatus.mockResolvedValue({ panel_running: true, app_running: true })
  getTotpStatus.mockResolvedValue({ enabled: false })
  listApiKeys.mockResolvedValue({ keys: [] })
  getUps.mockResolvedValue({ present: true, settings: { shutdown: {} }, shutdown_state: { phase: 'idle' } })
  getUpsShutdownPlan.mockResolvedValue({ catalog: { stacks: [], scripts: [] } })
  getIdentity.mockResolvedValue({ computer_name: 'old-name', comment: '', host_ip_config: 'auto' })
  getSystemSettings.mockResolvedValue({ power: { settings: { sleep: 0, displaysleep: 10, disksleep: 0, womp: 1 } } })
})

describe('Settings card writes that land after a tab switch', () => {
  it('keeps an API key created while the operator was on another tab', async () => {
    const reply = deferred()
    createApiKey.mockReturnValue(reply.promise)
    const wrapper = mountSettings(vi.fn())
    await flushPromises()
    await goTo('panel')
    const name = wrapper.findAll('input').find((i) => i.attributes('aria-label') === 'common.name')
    await name.setValue('ci')
    await button(wrapper, 'apikeys.create').trigger('click')
    await goTo('appearance')
    reply.resolve({ key: 'sk-plaintext-once', record: { id: 'k1', name: 'ci', role: 'member' } })
    await flushPromises()
    await goTo('panel')
    expect(wrapper.find('.apikey-created').exists(), 'the one-time key must be shown').toBe(true)
    expect(wrapper.find('.apikey-created').text()).toContain('sk-plaintext-once')
  })

  it('keeps recovery codes regenerated while the operator was on another tab', async () => {
    getTotpStatus.mockResolvedValue({ enabled: true, recovery_remaining: 3 })
    const reply = deferred()
    regenerateTotpRecovery.mockReturnValue(reply.promise)
    const wrapper = mountSettings(vi.fn())
    await flushPromises()
    await goTo('panel')
    const code = wrapper.findAll('input').find((i) => i.attributes('aria-label') === 'twofa.code_for_action')
    await code.setValue('123456')
    await button(wrapper, 'twofa.regen').trigger('click')
    await goTo('appearance')
    reply.resolve({ recovery_codes: ['aaaa-1111', 'bbbb-2222'] })
    await flushPromises()
    await goTo('panel')
    expect(wrapper.find('.twofa-recovery').exists(), 'fresh recovery codes must be shown').toBe(true)
    expect(wrapper.find('.twofa-recovery').text()).toContain('aaaa-1111')
  })

  it('keeps recovery codes from a pairing confirmed just before a tab switch', async () => {
    const reply = deferred()
    confirmTotp.mockReturnValue(reply.promise)
    const toast = vi.fn()
    const wrapper = mountSettings(toast)
    await flushPromises()
    await goTo('panel')
    const { enrollTotp } = await import('../api/client')
    enrollTotp.mockResolvedValue({ secret: 'S', otpauth_uri: 'otpauth://totp/x?secret=S', manual_entry: 'S' })
    await button(wrapper, 'twofa.enable').trigger('click')
    await vi.waitFor(() => expect(wrapper.find('input[autocomplete="one-time-code"]').exists()).toBe(true))
    await wrapper.find('input[autocomplete="one-time-code"]').setValue('654321')
    await button(wrapper, 'twofa.confirm').trigger('click')
    await goTo('appearance')
    reply.resolve({ recovery_codes: ['cccc-3333'] })
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('✅ twofa.enabled_toast')
    await goTo('panel')
    expect(wrapper.find('.twofa-recovery').text()).toContain('cccc-3333')
  })

  it('still reports a UPS save that finishes after a tab switch', async () => {
    const reply = deferred()
    putUpsSettings.mockReturnValue(reply.promise)
    const toast = vi.fn()
    const wrapper = mountSettings(toast)
    await flushPromises()
    await goTo('notify')
    const save = wrapper.findAll('button').find((b) => b.text() === 'common.save'
      && b.element.closest('.card')?.querySelector('h2')?.textContent === 'settings.ups_alerts')
    expect(save, 'UPS save button').toBeTruthy()
    await save.trigger('click')
    await goTo('appearance')
    reply.resolve({})
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('✅ common.save')
  })

  it('drops the reply once Settings itself is left', async () => {
    const reply = deferred()
    createApiKey.mockReturnValue(reply.promise)
    const toast = vi.fn()
    const wrapper = mountSettings(toast)
    await flushPromises()
    await goTo('panel')
    const name = wrapper.findAll('input').find((i) => i.attributes('aria-label') === 'common.name')
    await name.setValue('ci')
    await button(wrapper, 'apikeys.create').trigger('click')
    wrapper.unmount()
    mounted.splice(0)
    reply.resolve(Promise.reject(new Error('late')))
    await flushPromises()
    expect(toast).not.toHaveBeenCalled()
  })
})
