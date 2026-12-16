/**
 * Ollama status reads: the 10s poll answers from the server's 30s snapshot,
 * the re-read after an action (delete/unload/service) passes force=true and
 * rebuilds it. A poll tick landing while the forced read runs must not make
 * the page throw the forced (fresh) reply away and keep the cached one.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const polls = vi.hoisted(() => ({ callbacks: [] }))

vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key) => String(key), locale: { value: 'en' }, setLocale: vi.fn() }),
}))
vi.mock('../lib/poll', () => ({
  startVisibleInterval: (fn) => { polls.callbacks.push(fn); return () => {} },
}))
vi.mock('../api/client', () => ({
  getOllamaStatus: vi.fn(),
  controlOllamaService: vi.fn(),
  switchOllamaModel: vi.fn(),
  startOllamaPull: vi.fn(),
  getOllamaPullLog: vi.fn(),
  deleteOllamaModel: vi.fn(),
  unloadOllamaModel: vi.fn(),
  testOllamaModel: vi.fn(),
  chatOllamaModel: vi.fn(),
  doAction: vi.fn(),
  getSettings: vi.fn(),
  putSettings: vi.fn(),
}))

const api = await import('../api/client')
const Ollama = (await import('./Ollama.vue')).default

function status(models) {
  return {
    url: 'http://127.0.0.1:11434', installed: true, reachable: true, error: '',
    service: { label: 'com.x.ollama', loaded: true, running: true },
    models: models.map((name) => ({ name, size: 1e9 })),
    resident: [],
    pull: { running: false },
  }
}

function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

afterEach(() => {
  polls.callbacks.length = 0
  vi.clearAllMocks()
})

describe('Ollama forced read vs cached poll', () => {
  it('keeps the forced reply over a poll that started during it', async () => {
    api.getSettings.mockResolvedValue({ ollama: {} })
    api.getOllamaPullLog.mockResolvedValue({ running: false })
    api.getOllamaStatus.mockResolvedValueOnce(status(['old:1b', 'keep:1b']))
    const wrapper = mount(Ollama, { global: { stubs: { 'router-link': true }, provide: { toast: vi.fn() } } })
    await flushPromises()
    expect(wrapper.text()).toContain('old:1b')

    const forced = deferred()
    api.getOllamaStatus.mockReturnValueOnce(forced.promise)
      .mockResolvedValueOnce(status(['old:1b', 'keep:1b'])) // cached snapshot
    const refreshBtn = wrapper.findAll('button').find((b) => b.text() === 'common.refresh')
    await refreshBtn.trigger('click')
    expect(api.getOllamaStatus).toHaveBeenLastCalledWith(true)
    await polls.callbacks[0]()
    await flushPromises()

    forced.resolve(status(['keep:1b']))
    await flushPromises()
    expect(wrapper.text()).not.toContain('old:1b')
    expect(refreshBtn.attributes('disabled')).toBeUndefined()
    wrapper.unmount()
  })

  it('keeps Refresh busy until the forced read answers', async () => {
    api.getSettings.mockResolvedValue({ ollama: {} })
    api.getOllamaPullLog.mockResolvedValue({ running: false })
    api.getOllamaStatus.mockResolvedValueOnce(status(['a:1b']))
    const wrapper = mount(Ollama, { global: { stubs: { 'router-link': true }, provide: { toast: vi.fn() } } })
    await flushPromises()
    const forced = deferred()
    api.getOllamaStatus.mockReturnValueOnce(forced.promise).mockResolvedValueOnce(status(['a:1b']))
    const refreshBtn = wrapper.findAll('button').find((b) => b.text() === 'common.refresh')
    await refreshBtn.trigger('click')
    await polls.callbacks[0]()
    await flushPromises()
    expect(refreshBtn.attributes('disabled')).toBeDefined()
    forced.resolve(status(['a:1b']))
    await flushPromises()
    expect(refreshBtn.attributes('disabled')).toBeUndefined()
    wrapper.unmount()
  })
})
