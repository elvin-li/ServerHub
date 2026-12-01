/**
 * A Run pressed and then dismissed while the xterm chunk is still downloading
 * must not produce an orphan terminal or WebSocket when the chunk lands.
 * Own file because the xterm mock is held open by a gate that is released once.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getTerminal: vi.fn(),
  getContainers: vi.fn(),
}))
const xterm = vi.hoisted(() => {
  const state = { built: 0, release: null }
  state.gate = new Promise((resolve) => { state.release = resolve })
  return state
})

vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))
vi.mock('@xterm/xterm', async () => {
  await xterm.gate
  return {
    Terminal: class {
      constructor() { xterm.built += 1 }
      loadAddon() {}
      open() {}
      writeln() {}
      focus() {}
      onData() {}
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
  constructor() { this.readyState = 0; sockets.push(this) }
  addEventListener() {}
  close() { this.readyState = 3 }
}

beforeEach(() => {
  api.getTerminal.mockResolvedValue({ host_enabled: true })
  api.getContainers.mockResolvedValue({ containers: [] })
  vi.stubGlobal('WebSocket', FakeSocket)
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('Terminal open racing the xterm chunk', () => {
  it('abandons an open whose dialog was closed while xterm was loading', async () => {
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
    expect(document.body.querySelector('.terminal-dialog')).not.toBeNull()

    document.body.querySelector('.close-action').click()
    await flushPromises()
    xterm.release()
    await flushPromises()

    expect(xterm.built).toBe(0)
    expect(sockets).toHaveLength(0)
    wrapper.unmount()
  })
})
