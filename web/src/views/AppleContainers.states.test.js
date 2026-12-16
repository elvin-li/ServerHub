/**
 * Apple container page: pending, failed and loaded are three different states.
 *
 * It used to print the raw `err.message` in place of the table (a retry meant
 * pressing Refresh, and a failed log fetch hid the rows), and showed "no
 * containers" while the first inventory was still in flight.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  appleAction: vi.fn(),
  appleInventory: vi.fn(),
  appleLogs: vi.fn(),
  appleSystem: vi.fn(),
  appleSystemAction: vi.fn(),
  containerAction: vi.fn(),
  createNetwork: vi.fn(),
  createVolume: vi.fn(),
  execContainer: vi.fn(),
  inspectContainer: vi.fn(),
  prune: vi.fn(),
  pullImageApi: vi.fn(),
  removeImage: vi.fn(),
  removeNetwork: vi.fn(),
  removeVolume: vi.fn(),
  runContainer: vi.fn(),
}))
vi.mock('../api/client.js', () => api)
vi.mock('../i18n/index.js', () => ({
  injectI18n: () => ({ t: (key) => key }),
}))
vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key) => key }),
}))

import AppleContainers from './AppleContainers.vue'

const opts = { global: { stubs: { SkeletonLoader: { template: '<div data-testid="skeleton" />' } } } }

afterEach(() => { vi.clearAllMocks() })

describe('AppleContainers states', () => {
  it('shows a skeleton, not "empty", while the first inventory is in flight', async () => {
    api.appleInventory.mockReturnValue(new Promise(() => {}))
    const w = mount(AppleContainers, opts)
    await flushPromises()
    expect(w.find('[data-testid="skeleton"]').exists()).toBe(true)
    expect(w.text()).not.toContain('apple_container.empty')
    w.unmount()
  })

  it('says it failed (with a retry that works) instead of claiming empty', async () => {
    api.appleInventory.mockRejectedValueOnce(new Error('container system not running'))
    const w = mount(AppleContainers, opts)
    await flushPromises()
    const failure = w.find('.load-failure')
    expect(failure.exists()).toBe(true)
    expect(failure.text()).toContain('container system not running')
    expect(w.text()).not.toContain('apple_container.empty')
    expect(w.find('[data-testid="skeleton"]').exists()).toBe(false)

    api.appleInventory.mockResolvedValueOnce({ items: [{ name: 'xh', image: 'img', state: 'running' }] })
    await failure.find('button').trigger('click')
    await flushPromises()
    expect(w.find('.load-failure').exists()).toBe(false)
    expect(w.find('table').text()).toContain('xh')
    w.unmount()
  })

  it('says empty only after a successful empty read, and keeps rows when an action fails', async () => {
    api.appleInventory.mockResolvedValueOnce({ items: [] })
    const w = mount(AppleContainers, opts)
    await flushPromises()
    expect(w.text()).toContain('apple_container.empty')

    api.appleInventory.mockResolvedValueOnce({ items: [{ name: 'xh', image: 'img', state: 'running' }] })
    await w.findAll('.toolbar button').at(-1).trigger('click')
    await flushPromises()
    api.appleLogs.mockRejectedValueOnce(new Error('logs unavailable'))
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    const logsBtn = w.findAll('td.actions button')[0]
    await logsBtn.trigger('click')
    await flushPromises()
    expect(w.find('.load-failure').text()).toContain('logs unavailable')
    expect(w.find('table').text()).toContain('xh')
    w.unmount()
  })
})
