/**
 * The 20s list poll used to bump the same generation every action checks
 * on its way back, so any action that was still running when the poll
 * ticked dropped its own result: no toast, no follow-up refresh, an update
 * job never watched, an Inspect click that never opened, and a sub-tab whose
 * skeleton never cleared.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  batchContainers: vi.fn(),
  containerAction: vi.fn(),
  checkContainerUpdates: vi.fn(),
  containersAll: vi.fn(),
  createNetwork: vi.fn(),
  createVolume: vi.fn(),
  execContainer: vi.fn(),
  getContainers: vi.fn(),
  getDockerInfo: vi.fn(),
  getImages: vi.fn(),
  getNetworks: vi.fn(),
  getStackJob: vi.fn(),
  getVolumes: vi.fn(),
  inspectContainer: vi.fn(),
  openContainerLogs: vi.fn(),
  prune: vi.fn(),
  pullImageApi: vi.fn(),
  removeImage: vi.fn(),
  removeNetwork: vi.fn(),
  removeVolume: vi.fn(),
  runContainer: vi.fn(),
  setRestartPolicy: vi.fn(),
  updateContainer: vi.fn(),
}))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key) => key, errText: (v) => String(v), locale: { value: 'en' } }),
}))
const poll = vi.hoisted(() => ({ tick: null }))
vi.mock('../lib/poll', () => ({
  startVisibleInterval: (fn) => { poll.tick = fn; return () => {} },
}))

import Containers from './Containers.vue'

const MOUNT = {
  global: {
    provide: { toast: vi.fn() },
    stubs: { RouterLink: { template: '<a><slot /></a>' } },
  },
}

const WEB = { id: 'web', name: 'web', state: 'ok', raw_state: 'running', image: 'nginx:1' }

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockResolvedValue({})
  api.getContainers.mockResolvedValue({ engine_up: true, containers: [WEB], stats: {} })
})

afterEach(() => {
  vi.clearAllMocks()
})

function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

describe('Containers actions overlapping the list poll', () => {
  it('opens Inspect when the poll ticked while it was loading', async () => {
    const wrapper = mount(Containers, MOUNT)
    await flushPromises()
    const slow = deferred()
    api.inspectContainer.mockReturnValueOnce(slow.promise)
    const pending = wrapper.vm.openInspect(WEB)
    await poll.tick()
    slow.resolve({ Name: '/web', Env: [] })
    await pending
    await flushPromises()
    expect(wrapper.vm.inspectData).toEqual({ Name: '/web', Env: [] })
    wrapper.unmount()
  })

  it('still toasts and watches an update job started across a poll tick', async () => {
    vi.stubGlobal('confirm', () => true)
    const toast = vi.fn()
    const wrapper = mount(Containers, { global: { ...MOUNT.global, provide: { toast } } })
    await flushPromises()
    const slow = deferred()
    api.updateContainer.mockReturnValueOnce(slow.promise)
    api.getStackJob.mockResolvedValue({ running: false, log: 'pulled' })
    const pending = wrapper.vm.doUpdate(WEB)
    await poll.tick()
    slow.resolve({ ok: true, job_id: 'j1', message: 'started' })
    await pending
    await flushPromises()
    expect(toast).toHaveBeenCalledWith(expect.stringContaining('started'))
    expect(api.getStackJob).toHaveBeenCalledWith('j1')
    wrapper.unmount()
    vi.unstubAllGlobals()
  })

  it('clears a sub-tab skeleton whose read overlapped a poll tick', async () => {
    const wrapper = mount(Containers, MOUNT)
    await flushPromises()
    const slow = deferred()
    api.getImages.mockReturnValueOnce(slow.promise)
    const pending = wrapper.vm.loadImages()
    await poll.tick()
    slow.resolve({ images: [{ id: 'sha256:1', repo: 'nginx' }] })
    await pending
    await flushPromises()
    expect(wrapper.vm.subLoaded.images).toBe(true)
    expect(wrapper.vm.images).toHaveLength(1)
    wrapper.unmount()
  })

  it('a slow poll still cannot overwrite a newer list read', async () => {
    const wrapper = mount(Containers, MOUNT)
    await flushPromises()
    const slow = deferred()
    api.getContainers.mockReturnValueOnce(slow.promise)
    const first = poll.tick()
    api.getContainers.mockResolvedValueOnce({ engine_up: true, containers: [{ ...WEB, name: 'newer' }], stats: {} })
    await poll.tick()
    slow.resolve({ engine_up: true, containers: [{ ...WEB, name: 'older' }], stats: {} })
    await first
    await flushPromises()
    expect(wrapper.text()).toContain('newer')
    expect(wrapper.text()).not.toContain('older')
    wrapper.unmount()
  })
})
