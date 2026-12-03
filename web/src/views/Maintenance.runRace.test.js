/**
 * A maintenance run's reply was tied to the list read counter: when the 15s
 * list refresh (or a Refresh click) landed while runMaintenance was still
 * answering, the reply was dropped as "stale". A started task then opened no
 * log and said nothing, and a refused one showed no error.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getMaintenance: vi.fn(),
  getMaintenanceLog: vi.fn(),
  runMaintenance: vi.fn(),
}))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))
vi.mock('../lib/poll', () => ({ startVisibleInterval: () => () => {} }))

import Maintenance from './Maintenance.vue'

const TASK = { id: 'brew-up', name: 'Brew upgrade', desc: 'upgrade', running: false }
const button = (w, text) => w.findAll('button').find((b) => b.text() === text)

async function startRunThenRefresh() {
  const toast = vi.fn()
  let settle
  api.runMaintenance.mockImplementation(() => new Promise((resolve, reject) => { settle = { resolve, reject } }))
  const wrapper = mount(Maintenance, { global: { provide: { toast } } })
  await flushPromises()
  await button(wrapper, 'maintenance.run').trigger('click')
  // A list refresh lands while the run request is still answering.
  await button(wrapper, 'common.refresh').trigger('click')
  await flushPromises()
  return { wrapper, toast, settle }
}

beforeEach(() => {
  vi.stubGlobal('confirm', vi.fn(() => true))
  api.getMaintenance.mockResolvedValue([{ ...TASK }])
  api.getMaintenanceLog.mockResolvedValue({ log: 'done', running: false, rc: 0 })
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

describe('Maintenance run vs list refresh', () => {
  it('still opens the log of a run that started during a refresh', async () => {
    const { wrapper, toast, settle } = await startRunThenRefresh()
    settle.resolve({ ok: true })
    await flushPromises()
    expect(toast).toHaveBeenCalledWith(expect.stringContaining('maintenance.started'))
    expect(api.getMaintenanceLog).toHaveBeenCalledWith('brew-up')
    expect(wrapper.find('[role="dialog"]').exists()).toBe(true)
    wrapper.unmount()
  })

  it('still reports a run the server refused during a refresh', async () => {
    const { wrapper, toast, settle } = await startRunThenRefresh()
    settle.reject(new Error('busy'))
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('❌ busy')
    wrapper.unmount()
  })
})
