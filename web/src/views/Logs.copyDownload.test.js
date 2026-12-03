/**
 * Logs copy/download: the copy result is not tied to the 6s tail poll, and
 * the download link is attached and its blob URL kept alive past the click
 * (WebKit cancels a download whose blob URL is revoked in the same task).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({ getLogSources: vi.fn(), getLogTail: vi.fn() }))
const clipboard = vi.hoisted(() => ({ copyToClipboard: vi.fn() }))
const poll = vi.hoisted(() => ({ ticks: [], startVisibleInterval: null }))
poll.startVisibleInterval = (fn) => { poll.ticks.push(fn); return () => {} }

vi.mock('../api/client', () => api)
vi.mock('../lib/clipboard', () => clipboard)
vi.mock('../lib/poll', () => ({ startVisibleInterval: (fn, ms) => poll.startVisibleInterval(fn, ms) }))
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))

import Logs from './Logs.vue'

const btn = (wrapper, text) => wrapper.findAll('button').find((b) => b.text() === text)

beforeEach(() => {
  api.getLogSources.mockResolvedValue({ sources: [{ id: 'panel', name: 'Panel', exists: true, size: 12 }] })
  api.getLogTail.mockResolvedValue({ path: '/x/panel.log', size: 12, lines: 2, log: 'hello\nworld' })
})

afterEach(() => {
  poll.ticks.length = 0
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.clearAllMocks()
})

describe('Logs copy and download', () => {
  it('reports a copy that finished after a background tick', async () => {
    const toast = vi.fn()
    const wrapper = mount(Logs, { global: { provide: { toast }, stubs: { LoadFailure: true } } })
    await flushPromises()
    let finish
    clipboard.copyToClipboard.mockReturnValue(new Promise((r) => { finish = r }))
    await btn(wrapper, 'logs.copy').trigger('click')
    await poll.ticks[0]()
    await flushPromises()
    finish(true)
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('common.copied')
    wrapper.unmount()
  })

  it('clicks an attached link and revokes the blob URL only later', async () => {
    const wrapper = mount(Logs, { global: { provide: { toast: vi.fn() }, stubs: { LoadFailure: true } } })
    await flushPromises()
    vi.useFakeTimers()
    URL.createObjectURL = vi.fn(() => 'blob:log-1')
    URL.revokeObjectURL = vi.fn()
    let attached = null
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function click() {
      attached = document.body.contains(this)
    })
    await btn(wrapper, 'logs.download').trigger('click')
    expect(attached).toBe(true)
    expect(URL.revokeObjectURL).not.toHaveBeenCalled()
    vi.runAllTimers()
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:log-1')
    expect(document.querySelector('a[download]')).toBeNull()
    wrapper.unmount()
  })
})
