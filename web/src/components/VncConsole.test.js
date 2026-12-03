/**
 * A leftover / invalid console URL must fail the modal, not throw uncaught.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  createVmConsoleSession: vi.fn(),
}))

vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({
    t: (key) => key,
  }),
}))
vi.mock('../composables/useDismissable', () => ({ useDismissable: () => {} }))
const rfbs = vi.hoisted(() => [])
vi.mock('@novnc/novnc', () => ({
  default: class RFB {
    constructor() {
      this.scaleViewport = false
      this.viewOnly = false
      this.listeners = {}
      rfbs.push(this)
    }
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn) }
    emit(type, detail) { for (const fn of this.listeners[type] || []) fn({ detail }) }
    disconnect() {}
  },
}))

import VncConsole from './VncConsole.vue'

afterEach(() => {
  vi.clearAllMocks()
  rfbs.length = 0
})

describe('VncConsole leftover URL', () => {
  it('shows a failed status when the session URL is leftover junk', async () => {
    api.createVmConsoleSession.mockResolvedValue({
      ws_url: 'javascript:alert(1)',
      view_only: false,
      expires_in: Number.POSITIVE_INFINITY,
    })
    const wrapper = mount(VncConsole, {
      props: { vm: { name: 'desk', console_id: 'utm:desk', console: {} } },
    })
    await flushPromises()
    expect(wrapper.text()).toContain('vms.console_status_failed')
    wrapper.unmount()
  })

  it('does not interpolate leftover Infinity into the session toolbar', async () => {
    api.createVmConsoleSession.mockResolvedValue({
      ws_url: 'ws://127.0.0.1/vnc',
      view_only: false,
      expires_in: Number.POSITIVE_INFINITY,
      max_session_seconds: Number.NaN,
    })
    const wrapper = mount(VncConsole, {
      props: { vm: { name: 'desk', console_id: 'utm:desk', console: {} } },
    })
    await flushPromises()
    expect(wrapper.text()).not.toContain('Infinity')
    expect(wrapper.text()).not.toContain('NaN')
    wrapper.unmount()
  })
})

describe('VncConsole security failure', () => {
  it('keeps the server reason when noVNC follows securityfailure with an unclean disconnect', async () => {
    // noVNC's _fail() always fires 'disconnect' with clean=false right after
    // 'securityfailure'; the reason ("Authentication failed") was replaced by
    // the generic "connection lost".
    api.createVmConsoleSession.mockResolvedValue({ ws_url: 'ws://127.0.0.1/vnc', view_only: false })
    const wrapper = mount(VncConsole, {
      props: { vm: { name: 'desk', console_id: 'utm:desk', console: {} } },
    })
    await flushPromises()
    const client = rfbs[0]
    client.emit('securityfailure', { status: 1, reason: 'Authentication failed' })
    client.emit('disconnect', { clean: false })
    await flushPromises()
    expect(wrapper.find('.vnc-error').text()).toBe('Authentication failed')
    expect(wrapper.text()).toContain('vms.console_status_failed')
    wrapper.unmount()
  })
})
