/**
 * The 45s storage poll bumped the counter every disk action checks on its
 * way back, so a sleep / mount / rename / erase that overlapped a tick lost
 * its result: no toast, "running…" left on screen, the dialog left open and
 * the follow-up re-read cancelled. An erase that looks unfinished invites a
 * second one.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getSmartOverview: vi.fn(),
  getStorage: vi.fn(),
  getThresholds: vi.fn(),
  manageStorageDevice: vi.fn(),
  setDiskPower: vi.fn(),
  startSmartTest: vi.fn(),
}))

vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({
    t: (key, params = {}) => Object.entries(params).reduce(
      (text, [name, value]) => text.replace(`{${name}}`, value),
      key,
    ),
  }),
}))
const poll = vi.hoisted(() => ({ tick: null }))
vi.mock('../lib/poll', () => ({
  startVisibleInterval: (fn) => { poll.tick = fn; return () => {} },
}))

import MainArray from './MainArray.vue'

const LIST = { array: {}, totals: {}, volumes: [], disks: [], power_disks: [], managed: { volumes: [], disks: [] } }

function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockResolvedValue({})
  api.getStorage.mockResolvedValue(LIST)
})
afterEach(() => {
  vi.clearAllMocks()
  vi.unstubAllGlobals()
})

describe('MainArray disk actions overlapping the poll', () => {
  it('reports a disk sleep that finished after a poll tick', async () => {
    vi.stubGlobal('confirm', () => true)
    const toast = vi.fn()
    const wrapper = mount(MainArray, {
      global: { provide: { toast }, stubs: { RouterLink: { template: '<a><slot /></a>' } } },
    })
    await flushPromises()
    const slow = deferred()
    api.setDiskPower.mockReturnValueOnce(slow.promise)
    const pending = wrapper.vm.power({ id: 'disk4', name: 'Backup', size_gb: 500 }, 'sleep')
    await poll.tick()
    slow.resolve({ ok: true, message: 'asleep' })
    await pending
    await flushPromises()
    expect(toast).toHaveBeenCalledWith(expect.stringMatching(/^✅ .*disk4/))
    expect(wrapper.vm.lastMsg).toBe('asleep')
    wrapper.unmount()
  })
})
