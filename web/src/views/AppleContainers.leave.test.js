/**
 * Replies that land after the user left the Apple container page must not
 * write refs on the unmounted instance.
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
vi.mock('../i18n/index.js', () => ({ injectI18n: () => ({ t: (key) => key }) }))
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))

import AppleContainers from './AppleContainers.vue'

const opts = { global: { stubs: { SkeletonLoader: true } } }

function deferred() {
  let resolve
  let reject
  const promise = new Promise((res, rej) => { resolve = res; reject = rej })
  return { promise, resolve, reject }
}

afterEach(() => { vi.clearAllMocks() })

describe('AppleContainers leave guard', () => {
  it('drops a late inventory reply after unmount', async () => {
    const inv = deferred()
    api.appleInventory.mockReturnValue(inv.promise)
    const w = mount(AppleContainers, opts)
    await flushPromises()
    expect(w.vm.busy).toBe(true)
    w.unmount()
    inv.resolve({ items: [{ name: 'late', image: 'img', state: 'running' }] })
    await flushPromises()
    expect(w.vm.rows).toEqual([])
    expect(w.vm.loaded).toBe(false)
  })

  it('drops a late failure after unmount', async () => {
    const inv = deferred()
    api.appleInventory.mockReturnValue(inv.promise)
    const w = mount(AppleContainers, opts)
    await flushPromises()
    w.unmount()
    inv.reject(new Error('late failure'))
    await flushPromises()
    expect(w.vm.error).toBe('')
  })

  it('drops a late log reply after unmount', async () => {
    const logs = deferred()
    api.appleInventory.mockResolvedValue({ items: [{ name: 'xh', image: 'img', state: 'running' }] })
    api.appleLogs.mockReturnValue(logs.promise)
    const w = mount(AppleContainers, opts)
    await flushPromises()
    await w.findAll('td.actions button')[0].trigger('click')
    w.unmount()
    logs.resolve({ logs: 'late output' })
    await flushPromises()
    expect(w.vm.logs).toBe(null)
  })
})
