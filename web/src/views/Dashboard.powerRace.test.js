/**
 * Power / Screen Sharing reads were not sequenced. A heavy-tick (or
 * pull-to-refresh) getPower() that started before the operator enabled
 * Screen Sharing could answer after the post-enable re-read and put the
 * pill back to "off", offering Enable for a service that is now running.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  doAction: vi.fn(),
  getAlerts: vi.fn(),
  getBookmarks: vi.fn(),
  getContainers: vi.fn(),
  getHealthChecks: vi.fn(),
  getHost: vi.fn(),
  getListeningPorts: vi.fn(),
  getMetricsRange: vi.fn(),
  getOllamaStatus: vi.fn(),
  getPower: vi.fn(),
  getSensors: vi.fn(),
  getStatus: vi.fn(),
  getStorage: vi.fn(),
  getUps: vi.fn(),
  powerAction: vi.fn(),
  setSystemSharing: vi.fn(),
}))

const clipboard = vi.hoisted(() => ({
  copyToClipboard: vi.fn(),
}))

vi.mock('../api/client', () => api)
vi.mock('../lib/clipboard', () => clipboard)
vi.mock('../lib/poll', () => ({ startVisibleInterval: () => () => {} }))
vi.mock('../theme', () => ({
  injectTheme: () => ({
    theme: { value: 'macos' },
    resolveThemeId: () => 'macos',
    themes: [],
    setTheme: vi.fn(),
  }),
}))
vi.mock('../i18n', () => ({
  injectI18n: () => ({
    t: (key, params = {}) => Object.entries(params).reduce(
      (text, [name, value]) => text.replace(`{${name}}`, value),
      String(key),
    ),
    errText: (v) => String(v),
  }),
}))

import Dashboard from './Dashboard.vue'

function button(wrapper, text) {
  const found = wrapper.findAll('button').find((candidate) => candidate.text() === text)
  expect(found, `button ${text}`).toBeTruthy()
  return found
}

async function mountDash(toast = vi.fn(), provide = {}) {
  const wrapper = mount(Dashboard, {
    global: {
      provide: { toast, ...provide },
      stubs: {
        RouterLink: { template: '<a class="router-link-stub"><slot /></a>' },
        LineChart: true,
        StackBar: true,
      },
    },
  })
  await flushPromises()
  await flushPromises()
  return { wrapper, toast }
}

beforeEach(() => {
  api.getAlerts.mockResolvedValue({ alerts: [] })
  api.getBookmarks.mockResolvedValue({ bookmarks: [] })
  api.getContainers.mockResolvedValue({ containers: [], stats: {} })
  api.getHealthChecks.mockResolvedValue({ summary: { ok: 0, warn: 0, error: 0 }, checks: [] })
  api.getHost.mockResolvedValue({ hostname: 'test-host', ncpu: 8 })
  api.getListeningPorts.mockResolvedValue({ ports: [] })
  api.getMetricsRange.mockResolvedValue({ points: [], tier: 'raw', since: 0, until: 1 })
  api.getOllamaStatus.mockResolvedValue({ installed: false, reachable: false, url: 'http://127.0.0.1:11434' })
  api.getPower.mockResolvedValue({
    screen_sharing: { running: true, vnc_url: 'vnc://192.0.2.10:5900' },
  })
  api.getSensors.mockResolvedValue({ cpu: {}, memory: {}, network: {} })
  api.getStatus.mockResolvedValue({
    groups: [
      {
        group: 'Apps',
        services: [
          {
            id: 'nginx',
            name: 'Nginx',
            state: 'down',
            detail: 'exited',
            actions: ['start', 'restart'],
          },
        ],
      },
    ],
  })
  api.getStorage.mockResolvedValue({ volumes: [], disks: [] })
  api.getUps.mockResolvedValue({ present: false })
  clipboard.copyToClipboard.mockResolvedValue(true)
})

afterEach(() => {
  vi.clearAllMocks()
  vi.unstubAllGlobals()
})

describe('Dashboard power reads', () => {
  it('keeps the newest Screen Sharing state when an older read lands late', async () => {
    vi.stubGlobal('confirm', () => true)
    let releaseOld
    api.getPower
      .mockResolvedValueOnce({ screen_sharing: { running: false } })
      .mockImplementationOnce(() => new Promise((resolve) => { releaseOld = resolve }))
      .mockResolvedValue({ screen_sharing: { running: true, vnc_url: 'vnc://192.0.2.10:5900' } })
    api.setSystemSharing.mockResolvedValue({ ok: true, message: 'on' })
    const { wrapper } = await mountDash()
    const enable = () => wrapper.find('button[aria-label="power.enable_ss"]')
    const disable = () => wrapper.find('button[aria-label="power.disable_ss"]')
    expect(enable().exists()).toBe(true)

    // A full refresh starts a power read that will answer late.
    window.dispatchEvent(new Event('ptr-refresh'))
    await flushPromises()
    await enable().trigger('click')
    await flushPromises()
    expect(disable().exists()).toBe(true)

    releaseOld({ screen_sharing: { running: false } })
    await flushPromises()
    expect(disable().exists()).toBe(true)
    wrapper.unmount()
  })
})
