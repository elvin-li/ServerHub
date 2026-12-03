/**
 * Every tab loader (system bundle, identity, Docker, 2FA, API keys, UPS)
 * compared its reply against the counter that the page-level Reload bumps.
 * Pressing Reload (or saving a general setting, which reloads) while a tab's
 * read was in flight dropped that reply for good: the system bundle takes
 * ~1.5 s, and the tab then said "Loading…" until the operator switched tabs.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { reactive, ref } from 'vue'

const api = vi.hoisted(() => ({
  changeAuthPassword: vi.fn(),
  controlPanelService: vi.fn(),
  forceAlertCheck: vi.fn(),
  generateDiagnostics: vi.fn(),
  getDockerInfo: vi.fn(),
  getHost: vi.fn(),
  getIdentity: vi.fn(),
  getLauncherStatus: vi.fn(),
  getSettings: vi.fn(),
  getSystemSettings: vi.fn(),
  getUps: vi.fn(),
  getUpsShutdownPlan: vi.fn(),
  openLauncherApp: vi.fn(),
  putIdentity: vi.fn(),
  putSettings: vi.fn(),
  setLauncherLogin: vi.fn(),
  testNotify: vi.fn(),
}))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({
    t: (key) => key,
    locale: ref('en'),
    locales: [],
    setLocale: vi.fn(),
  }),
}))
vi.mock('../theme', () => ({
  injectTheme: () => ({
    theme: ref('macos'),
    appliedTheme: ref('macos'),
    density: ref('compact'),
    themes: [],
    densities: [],
    followSystem: ref(true),
    setTheme: vi.fn(),
    setFollowSystem: vi.fn(),
    setDensity: vi.fn(),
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

import Settings from './Settings.vue'
// These cards are async chunks of Settings.vue; loading them up front lets flushPromises() settle them.
import '../components/SettingsApiKeys.vue'
import '../components/SettingsLauncher.vue'
import '../components/SettingsTwofa.vue'
import '../components/SettingsUps.vue'

function settingsPayload() {
  return {
    version: 'test',
    host_ip_config: 'auto',
    paths: {},
    auth: { enabled: true, username: 'admin', has_password: true },
    notify: {},
    thresholds: {},
    ip_aliases: {},
    terminal: {},
  }
}

async function mountSettings() {
  const wrapper = mount(Settings, {
    global: {
      provide: { toast: vi.fn() },
      stubs: { RouterLink: { template: '<a><slot /></a>' } },
    },
  })
  await flushPromises()
  return wrapper
}

async function selectTab(id) {
  route.query = { ...route.query, tab: id }
  await flushPromises()
}

beforeEach(() => {
  route.query = {}
  api.getSettings.mockResolvedValue(settingsPayload())
  api.getHost.mockResolvedValue({ hostname: 'test-host' })
  api.getIdentity.mockResolvedValue({})
})

afterEach(() => {
  vi.clearAllMocks()
})

describe('Settings tab reads vs page Reload', () => {
  it('still fills the UPS card when its read answers after Reload', async () => {
    let release
    api.getUps.mockImplementation(() => new Promise((resolve) => { release = resolve }))
    api.getUpsShutdownPlan.mockResolvedValue({ steps: [] })
    const wrapper = await mountSettings()
    await selectTab('notify')
    expect(wrapper.html()).not.toContain('settings.ups_alerts_enable')

    const reload = wrapper.findAll('button').find((b) => b.text() === 'common.reload')
    expect(reload, 'page reload button').toBeTruthy()
    await reload.trigger('click')
    release({ settings: { alerts_enabled: true, low_battery_pct: 20, shutdown: {} } })
    await flushPromises()

    expect(wrapper.html()).toContain('settings.ups_alerts_enable')
    wrapper.unmount()
  })

  it('still reports a failed appearance save after Reload', async () => {
    const toast = vi.fn()
    let fail
    api.putSettings.mockImplementation(() => new Promise((_, reject) => { fail = reject }))
    const wrapper = mount(Settings, {
      global: { provide: { toast }, stubs: { RouterLink: { template: '<a><slot /></a>' } } },
    })
    await flushPromises()
    api.getUps.mockResolvedValue({ settings: {} })
    await selectTab('notify')
    wrapper.vm.$.setupState.persistUi({ density: 'compact' })
    const reload = wrapper.findAll('button').find((b) => b.text() === 'common.reload')
    await reload.trigger('click')
    fail(new Error('disk full'))
    await flushPromises()
    expect(toast).toHaveBeenCalledWith(expect.stringContaining('appearance.save_server_failed'))
    wrapper.unmount()
  })
})
