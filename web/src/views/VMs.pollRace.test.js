/**
 * The 15s VM list poll bumped the generation every action checks on its way
 * back, so an orb create (which takes well over 15s) or a VM action that
 * overlapped a tick dropped its own result: no toast, the create dialog
 * stayed open and the status line kept saying "creating…".
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({ createVm: vi.fn(), getVms: vi.fn(), vmAction: vi.fn() }))
const poll = vi.hoisted(() => ({ tick: null }))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))
vi.mock('../lib/poll', () => ({
  startVisibleInterval: (fn) => { poll.tick = fn; return () => {} },
}))
vi.mock('../composables/useDismissable', () => ({ useDismissable: () => {} }))
vi.mock('../components/VncConsole.vue', () => ({ default: { template: '<div />' } }))

import VMs from './VMs.vue'

function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

const LIST = { orb_available: true, vms: [{ id: 'orb:u', name: 'u', state: 'ok', backend: 'orb', actions: ['stop'] }] }

beforeEach(() => {
  api.getVms.mockResolvedValue(LIST)
})
afterEach(() => {
  vi.clearAllMocks()
  vi.unstubAllGlobals()
})

describe('VMs actions overlapping the list poll', () => {
  it('finishes a create that outlived a poll tick', async () => {
    const toast = vi.fn()
    const wrapper = mount(VMs, { global: { provide: { toast } } })
    await flushPromises()
    const slow = deferred()
    api.createVm.mockReturnValueOnce(slow.promise)
    const pending = wrapper.vm.doCreate()
    await poll.tick()
    slow.resolve({ ok: true, message: 'made' })
    await pending
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('✅ vms.created')
    expect(wrapper.vm.showCreate).toBe(false)
    expect(wrapper.vm.msg).toBe('made')
    wrapper.unmount()
  })

  it('a slow poll still cannot overwrite a newer list read', async () => {
    const wrapper = mount(VMs, { global: { provide: { toast: vi.fn() } } })
    await flushPromises()
    const slow = deferred()
    api.getVms.mockReturnValueOnce(slow.promise)
    const first = poll.tick()
    api.getVms.mockResolvedValueOnce({ ...LIST, vms: [{ ...LIST.vms[0], name: 'newer' }] })
    await poll.tick()
    slow.resolve({ ...LIST, vms: [{ ...LIST.vms[0], name: 'older' }] })
    await first
    await flushPromises()
    expect(wrapper.text()).toContain('newer')
    expect(wrapper.text()).not.toContain('older')
    wrapper.unmount()
  })
})
