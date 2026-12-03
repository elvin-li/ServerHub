/**
 * Refresh is not gated on a running action or a settings save, and load()
 * bumped the generation those check on the way back. A Refresh during a
 * minutes-long backup dropped its result: no toast, no last-run summary.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key) => String(key), locale: { value: 'en' }, setLocale: vi.fn() }),
}))
vi.mock('../api/client', () => ({
  getPhotosHubStatus: vi.fn(),
  getPhotosHubConfig: vi.fn(),
  patchPhotosHubConfig: vi.fn(),
  getPhotosHubPending: vi.fn(),
  photosHubThumbUrl: (id) => `/t/${id}`,
  postPhotosHubAction: vi.fn(),
  postPhotosHubPendingRemove: vi.fn(),
  getPhotosHubLogs: vi.fn(),
}))
const api = await import('../api/client')
const PhotosHub = (await import('./PhotosHub.vue')).default

const STATUS = { ts: 'a', photoshub_ok: true, gates: {}, links: {}, delete_review: { pending_count: 0 } }

function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

afterEach(() => {
  vi.clearAllMocks()
  vi.unstubAllGlobals()
})

describe('PhotosHub action overlapping a Refresh', () => {
  it('reports a backup that finished after a manual Refresh', async () => {
    vi.stubGlobal('confirm', () => true)
    api.getPhotosHubStatus.mockResolvedValue(STATUS)
    const toast = vi.fn()
    const wrapper = mount(PhotosHub, { global: { provide: { toast } } })
    await flushPromises()
    const slow = deferred()
    api.postPhotosHubAction.mockReturnValueOnce(slow.promise)
    const pending = wrapper.vm.run('backup')
    await wrapper.vm.load()
    slow.resolve({ action: 'backup', ok: true, status_after: { ...STATUS, ts: 'after' } })
    await pending
    await flushPromises()
    expect(toast).toHaveBeenCalledWith(expect.stringMatching(/^✅ .*act_backup/))
    expect(wrapper.vm.lastAction.ok).toBe(true)
    wrapper.unmount()
  })

  it('a slower earlier status read cannot overwrite a newer one', async () => {
    api.getPhotosHubStatus.mockResolvedValue(STATUS)
    const wrapper = mount(PhotosHub, { global: { provide: { toast: vi.fn() } } })
    await flushPromises()
    const slow = deferred()
    api.getPhotosHubStatus.mockReturnValueOnce(slow.promise)
    const first = wrapper.vm.load()
    api.getPhotosHubStatus.mockResolvedValueOnce({ ...STATUS, ts: 'newer' })
    await wrapper.vm.load()
    slow.resolve({ ...STATUS, ts: 'older' })
    await first
    await flushPromises()
    expect(wrapper.vm.data.ts).toBe('newer')
    expect(wrapper.vm.loading).toBe(false)
    wrapper.unmount()
  })
})
