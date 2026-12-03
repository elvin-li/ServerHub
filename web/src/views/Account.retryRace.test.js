/**
 * The 2FA card's Retry re-reads the TOTP status and bumped the counter every
 * write on this page compared against. A password change answering after a
 * Retry click was dropped: no "password updated" toast and the three password
 * fields stayed filled, so the operator could not tell the rotation (which
 * revokes their other sessions) had happened.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  changeAuthPassword: vi.fn(),
  getTotpStatus: vi.fn(),
  enrollTotp: vi.fn(),
  confirmTotp: vi.fn(),
  disableTotp: vi.fn(),
  regenerateTotpRecovery: vi.fn(),
}))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))

import Account from './Account.vue'
import { applyAuthStatus } from '../lib/authState'

beforeEach(() => {
  vi.clearAllMocks()
  vi.stubGlobal('confirm', () => true)
  applyAuthStatus({ authenticated: true, username: 'mom', role: 'member', resources: [], can_manage: false })
})

describe('Account password change vs 2FA retry', () => {
  it('still confirms a password change that answers after Retry', async () => {
    api.getTotpStatus.mockRejectedValueOnce(new Error('down')).mockResolvedValue({ enabled: false })
    let release
    api.changeAuthPassword.mockImplementation(() => new Promise((resolve) => { release = resolve }))
    const toast = vi.fn()
    const wrapper = mount(Account, { global: { provide: { toast } } })
    await flushPromises()

    const pw = wrapper.findAll('input[type="password"]')
    await pw[0].setValue('old-password-1')
    await pw[1].setValue('new-password-12345')
    await pw[2].setValue('new-password-12345')
    await wrapper.findAll('button').find((b) => b.text() === 'settings.update_password' || b.classes().includes('primary')).trigger('click')
    expect(api.changeAuthPassword).toHaveBeenCalled()

    await wrapper.findAll('button').find((b) => b.text() === 'common.retry').trigger('click')
    release({ ok: true })
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('✅ settings.password_updated')
    expect(wrapper.findAll('input[type="password"]').every((i) => i.element.value === '')).toBe(true)
    wrapper.unmount()
  })
})
