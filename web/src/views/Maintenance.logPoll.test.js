/**
 * The maintenance log tail asks the host for nothing while the tab is hidden,
 * backs off while the host keeps failing, and notes the outage once.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getMaintenance: vi.fn(),
  getMaintenanceLog: vi.fn(),
  runMaintenance: vi.fn(),
}))

vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key) => key }),
}))
vi.mock('../lib/poll', () => ({ startVisibleInterval: () => () => {} }))

import Maintenance from './Maintenance.vue'

function setHidden(hidden) {
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden })
}

async function openLog() {
  const wrapper = mount(Maintenance, { global: { provide: { toast: vi.fn() } } })
  await flushPromises()
  await wrapper.findAll('button').find((b) => b.text() === 'maintenance.log').trigger('click')
  await flushPromises()
  return wrapper
}

beforeEach(() => {
  vi.useFakeTimers()
  setHidden(false)
  api.getMaintenance.mockResolvedValue([{ id: 'brew-up', name: 'Brew upgrade', desc: 'u', running: false }])
})

afterEach(() => {
  vi.useRealTimers()
  delete document.hidden
  vi.clearAllMocks()
})

describe('Maintenance log tail', () => {
  it('does not read the log while the tab is hidden, and resumes when shown', async () => {
    api.getMaintenanceLog.mockResolvedValue({ log: 'x', running: true })
    const wrapper = await openLog()
    expect(api.getMaintenanceLog).toHaveBeenCalledTimes(1)
    setHidden(true)
    await vi.advanceTimersByTimeAsync(1500 * 5)
    expect(api.getMaintenanceLog).toHaveBeenCalledTimes(1)
    setHidden(false)
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(api.getMaintenanceLog).toHaveBeenCalledTimes(2)
    wrapper.unmount()
  })

  it('backs off 1.5x per failure and writes the warning once', async () => {
    api.getMaintenanceLog.mockRejectedValue(new Error('down'))
    const wrapper = await openLog()
    expect(api.getMaintenanceLog).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(2249)
    expect(api.getMaintenanceLog).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1)
    expect(api.getMaintenanceLog).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(3374)
    expect(api.getMaintenanceLog).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(1)
    expect(api.getMaintenanceLog).toHaveBeenCalledTimes(3)
    expect(wrapper.text().split('⚠ down').length - 1).toBe(1)
    wrapper.unmount()
  })

  it('stops reading after unmount', async () => {
    api.getMaintenanceLog.mockResolvedValue({ log: 'x', running: true })
    const wrapper = await openLog()
    wrapper.unmount()
    await vi.advanceTimersByTimeAsync(1500 * 5)
    expect(api.getMaintenanceLog).toHaveBeenCalledTimes(1)
  })
})
