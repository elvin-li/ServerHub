/**
 * Terminal loads that finish after leave must not toast, and a failed status
 * read must explain the disabled Run button instead of only toasting.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getTerminal: vi.fn(),
  getContainers: vi.fn(),
}))

vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key) => key }),
}))
vi.mock('@xterm/xterm', () => ({ Terminal: class {} }))
vi.mock('@xterm/addon-fit', () => ({ FitAddon: class {} }))
vi.mock('@xterm/xterm/css/xterm.css', () => ({}))
vi.mock('../composables/useDismissable', () => ({ useDismissable: () => {} }))

import Terminal from './Terminal.vue'

beforeEach(() => {
  api.getTerminal.mockResolvedValue({ host_enabled: true })
  api.getContainers.mockResolvedValue({ containers: [] })
})

afterEach(() => {
  vi.clearAllMocks()
})

describe('Terminal leave-guards', () => {
  it('does not toast a status load that fails after leave', async () => {
    let rejectStatus
    api.getTerminal.mockImplementation(() => new Promise((_, reject) => { rejectStatus = reject }))
    const toast = vi.fn()
    const wrapper = mount(Terminal, {
      global: {
        provide: { toast },
        stubs: { RouterLink: { template: '<a><slot /></a>' } },
      },
    })
    wrapper.unmount()
    rejectStatus(new Error('gone'))
    await flushPromises()
    expect(toast).not.toHaveBeenCalled()
  })

  it('does not throw when container discovery fails after leave', async () => {
    let rejectContainers
    api.getContainers.mockImplementation(() => new Promise((_, reject) => { rejectContainers = reject }))
    const toast = vi.fn()
    const wrapper = mount(Terminal, {
      global: {
        provide: { toast },
        stubs: { RouterLink: { template: '<a><slot /></a>' } },
      },
    })
    await flushPromises()
    wrapper.unmount()
    rejectContainers(new Error('docker down'))
    await flushPromises()
    expect(toast).not.toHaveBeenCalled()
  })
})

describe('Terminal reopen', () => {
  class FakeSocket {
    static OPEN = 1
    static CLOSING = 2
    static all = []
    constructor(url) {
      this.url = url
      this.readyState = 0
      this.listeners = {}
      this.sent = []
      FakeSocket.all.push(this)
    }
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn) }
    removeEventListener(type, fn) { this.listeners[type] = (this.listeners[type] || []).filter((f) => f !== fn) }
    emit(type, event = {}) { for (const fn of this.listeners[type] || []) fn({ target: this, ...event }) }
    send(data) { this.sent.push(data) }
    // A real close is asynchronous: the 'close' event arrives after the
    // closing handshake, i.e. after the caller has moved on.
    close() { this.readyState = FakeSocket.CLOSING }
  }

  let realWS
  let realRO
  beforeEach(() => {
    FakeSocket.all = []
    realWS = globalThis.WebSocket
    realRO = globalThis.ResizeObserver
    globalThis.WebSocket = FakeSocket
    globalThis.ResizeObserver = class { observe() {} disconnect() {} }
  })
  afterEach(() => {
    globalThis.WebSocket = realWS
    globalThis.ResizeObserver = realRO
  })

  it('ignores the late close of the previous socket after a quick reopen', async () => {
    const xterm = await import('@xterm/xterm')
    const fit = await import('@xterm/addon-fit')
    const written = []
    xterm.Terminal.prototype.open = () => {}
    xterm.Terminal.prototype.writeln = (s) => { written.push(s) }
    xterm.Terminal.prototype.write = (s) => { written.push(s) }
    xterm.Terminal.prototype.focus = () => {}
    xterm.Terminal.prototype.dispose = () => {}
    xterm.Terminal.prototype.loadAddon = () => {}
    xterm.Terminal.prototype.onData = () => {}
    fit.FitAddon.prototype.fit = () => {}
    const wrapper = mount(Terminal, {
      attachTo: document.body,
      global: {
        provide: { toast: vi.fn() },
        stubs: { RouterLink: { template: '<a><slot /></a>' } },
      },
    })
    await flushPromises()
    await wrapper.find('button.primary').trigger('click')
    await flushPromises()
    const first = FakeSocket.all[0]
    first.readyState = 1
    first.emit('message', { data: JSON.stringify({ type: 'ready', session: 's1' }) })
    await flushPromises()

    // Close, then reopen before the first socket's close event lands.
    document.querySelector('.close-action').click()
    await flushPromises()
    await wrapper.find('button.primary').trigger('click')
    await flushPromises()
    const second = FakeSocket.all[1]
    second.readyState = 1
    second.emit('message', { data: JSON.stringify({ type: 'ready', session: 's2' }) })
    await flushPromises()
    written.length = 0

    first.emit('close')
    first.emit('message', { data: new ArrayBuffer(2) })
    await flushPromises()
    expect(document.querySelector('.status-dot').classList.contains('live')).toBe(true)
    expect(document.querySelector('.session-id').textContent).toBe('s2')
    expect(written.join('')).not.toContain('terminal.disconnected')
    expect(written).toHaveLength(0)
    wrapper.unmount()
  })

  it('writes its own status lines through the dictionary', async () => {
    const xterm = await import('@xterm/xterm')
    const fit = await import('@xterm/addon-fit')
    const written = []
    xterm.Terminal.prototype.open = () => {}
    xterm.Terminal.prototype.writeln = (s) => { written.push(s) }
    xterm.Terminal.prototype.write = (s) => { written.push(s) }
    xterm.Terminal.prototype.focus = () => {}
    xterm.Terminal.prototype.dispose = () => {}
    xterm.Terminal.prototype.loadAddon = () => {}
    xterm.Terminal.prototype.onData = () => {}
    fit.FitAddon.prototype.fit = () => {}
    const wrapper = mount(Terminal, {
      attachTo: document.body,
      global: {
        provide: { toast: vi.fn() },
        stubs: { RouterLink: { template: '<a><slot /></a>' } },
      },
    })
    await flushPromises()
    await wrapper.find('button.primary').trigger('click')
    await flushPromises()
    const socket = FakeSocket.all[0]
    expect(written.join('')).toContain('terminal.connecting')
    socket.emit('error')
    expect(written.join('')).toContain('terminal.ws_failed')
    socket.readyState = 1
    socket.emit('message', { data: JSON.stringify({ type: 'error' }) })
    expect(written.join('')).toContain('terminal.error_generic')
    socket.emit('close')
    expect(written.join('')).toContain('[terminal.disconnected]')
    expect(written.join('')).not.toMatch(/WebSocket connection|connecting…|\[disconnected\]/)
    wrapper.unmount()
  })
})

describe('Terminal status load failure', () => {
  it('shows a retryable banner instead of a silently disabled Run button', async () => {
    // `status` stays null when the read fails, which disables the host Run
    // button; the banner is the only durable statement of why (the toast is
    // gone in four seconds).
    api.getTerminal.mockRejectedValueOnce(new Error('backend unreachable'))
    const wrapper = mount(Terminal, {
      global: {
        provide: { toast: vi.fn() },
        stubs: { RouterLink: { template: '<a><slot /></a>' } },
      },
    })
    await flushPromises()
    expect(wrapper.html()).toContain('load-failure')
    expect(wrapper.html()).toContain('backend unreachable')
    expect(wrapper.html()).toContain('common.retry')

    // Retry re-runs load(); a success clears the banner.
    await wrapper.find('.load-failure button').trigger('click')
    await flushPromises()
    expect(wrapper.html()).not.toContain('load-failure')
    wrapper.unmount()
  })
})
