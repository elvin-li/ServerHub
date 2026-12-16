/**
 * Services list replies are not sequenced by arrival.
 *
 * The 15-second poll and a forced refresh (Refresh button, the re-read after
 * an action) can be in flight together. A slow poll that started before the
 * action used to land after the forced read and put the pre-action state back
 * on screen until the next poll, e.g. a service just started shown as down.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  adoptService: vi.fn(),
  bulkServiceAction: vi.fn(),
  doAction: vi.fn(),
  forgetServiceScript: vi.fn(),
  getServiceDetail: vi.fn(),
  getServiceLogs: vi.fn(),
  getServices: vi.fn(),
  getServiceUninstallPreview: vi.fn(),
  setServiceHidden: vi.fn(),
  uninstallService: vi.fn(),
  updateServiceOverride: vi.fn(),
  updateServicePolicy: vi.fn(),
  reconcileServices: vi.fn(),
  updateServiceScript: vi.fn(),
}))
const poll = vi.hoisted(() => ({ tick: null }))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key) => key, errText: (v) => String(v), locale: { value: 'en' } }),
}))
vi.mock('../lib/poll', () => ({
  startVisibleInterval: (fn) => { poll.tick = fn; return () => {} },
}))

import Services from './Services.vue'

const MOUNT = {
  global: {
    provide: { toast: vi.fn() },
    stubs: { RouterLink: { template: '<a><slot /></a>' } },
  },
}

function status(state) {
  return {
    ts: '12:00:00',
    engine_up: true,
    service_total: 1,
    counts: { ok: state === 'ok' ? 1 : 0, warn: 0, down: state === 'down' ? 1 : 0, stopped: 0 },
    problems: state === 'down' ? [{ id: 'db', name: 'db', state: 'down' }] : [],
    links: [],
    groups: [{ group: 'data', services: [{ id: 'db', name: 'db', state, kind: 'container', group: 'data' }] }],
  }
}

function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockResolvedValue({})
})
afterEach(() => {
  vi.clearAllMocks()
})

describe('Services refresh ordering', () => {
  it('a slow poll that lands after a forced refresh does not restore the older state', async () => {
    api.getServices.mockResolvedValueOnce(status('down'))
    const wrapper = mount(Services, MOUNT)
    await flushPromises()
    expect(wrapper.find('tbody .led + .sr-only').text()).toBe('services.state_down')

    const slowPoll = deferred()
    api.getServices.mockReturnValueOnce(slowPoll.promise)
    const pending = poll.tick()

    api.getServices.mockResolvedValueOnce(status('ok'))
    await wrapper.find('button.primary').trigger('click')
    await flushPromises()
    expect(wrapper.find('tbody .led + .sr-only').text()).toBe('services.state_ok')

    slowPoll.resolve(status('down'))
    await pending
    await flushPromises()
    expect(wrapper.find('tbody .led + .sr-only').text()).toBe('services.state_ok')
    wrapper.unmount()
  })

  it('a forced refresh still wins over a poll that started after it', async () => {
    // The poll answers from the server cache, which a forced rebuild only
    // replaces when it finishes; the forced answer is the newer one.
    api.getServices.mockResolvedValueOnce(status('down'))
    const wrapper = mount(Services, MOUNT)
    await flushPromises()

    const slowForce = deferred()
    api.getServices.mockReturnValueOnce(slowForce.promise)
    await wrapper.find('button.primary').trigger('click')

    api.getServices.mockResolvedValueOnce(status('down'))
    await poll.tick()
    await flushPromises()

    slowForce.resolve(status('ok'))
    await flushPromises()
    expect(wrapper.find('tbody .led + .sr-only').text()).toBe('services.state_ok')
    expect(wrapper.find('button.primary').attributes('disabled')).toBeUndefined()
    wrapper.unmount()
  })
})
