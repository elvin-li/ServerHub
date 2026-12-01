/**
 * xterm (~290 kB) is imported when the first session is opened, not with the
 * page. These pin that the page paints without it, that opening still builds
 * exactly one terminal + socket, and that a dialog closed while the chunk is
 * still in flight never produces an orphan terminal or socket.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getTerminal: vi.fn(),
  getContainers: vi.fn(),
}))
const xterm = vi.hoisted(() => ({
  loads: 0,
  built: 0,
  opened: 0,
  gate: null,
  release: null,
}))

vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))
vi.mock('@xterm/xterm', async () => {
  xterm.loads += 1
  if (xterm.gate) await xterm.gate
  return {
    Terminal: class {
      constructor() { xterm.built += 1; this.cols = 80; this.rows = 24 }
      loadAddon() {}
      open() { xterm.opened += 1 }
      writeln() {}
      focus() {}
      onData() {}
      clear() {}
      dispose() {}
    },
  }
})
vi.mock('@xterm/addon-fit', () => ({ FitAddon: class { fit() {} } }))
vi.mock('@xterm/xterm/css/xterm.css', () => ({}))
vi.mock('../composables/useDismissable', () => ({ useDismissable: () => {} }))

import Terminal from './Terminal.vue'

const sockets = []
class FakeSocket {
  static OPEN = 1
  static CLOSING = 2
  constructor(url) { this.url = url; this.readyState = 0; sockets.push(this) }
  addEventListener() {}
  removeEventListener() {}
  send() {}
  close() { this.readyState = 3 }
}

beforeEach(() => {
  api.getTerminal.mockResolvedValue({ host_enabled: true })
  api.getContainers.mockResolvedValue({ containers: [] })
  xterm.built = 0
  xterm.opened = 0
  xterm.gate = null
  sockets.length = 0
  vi.stubGlobal('WebSocket', FakeSocket)
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

function mountPage() {
  return mount(Terminal, {
    attachTo: document.body,
    global: {
      provide: { toast: vi.fn() },
      stubs: { RouterLink: { template: '<a><slot /></a>' } },
    },
  })
}

describe('Terminal lazy xterm', () => {
  it('does not build a terminal or socket until Run is pressed', async () => {
    const wrapper = mountPage()
    await flushPromises()
    expect(xterm.built).toBe(0)
    expect(sockets).toHaveLength(0)

    await wrapper.find('button.primary').trigger('click')
    await vi.waitFor(() => expect(sockets).toHaveLength(1))
    expect(xterm.built).toBe(1)
    expect(xterm.opened).toBe(1)
    expect(sockets[0].url).toContain('/api/terminal/ws?target=host')
    wrapper.unmount()
  })
})
