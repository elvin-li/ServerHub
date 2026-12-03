/**
 * The macOS-users Refresh button bumps the page's load counter, and every
 * panel-account read and action compared against that same counter. A
 * Refresh click while the account list (or the service picker) was still
 * loading dropped that reply for good — the accounts table said "loading"
 * forever — and a Refresh during "create member" swallowed its success/error
 * toast and left the form open with the typed password, inviting a second,
 * failing submit.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getUsers: vi.fn(),
  listPanelAccounts: vi.fn(),
  createPanelAccount: vi.fn(),
  setPanelAccountResources: vi.fn(),
  resetPanelAccountPassword: vi.fn(),
  deletePanelAccount: vi.fn(),
  adminDisableTotp: vi.fn(),
  getServices: vi.fn(),
}))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key, params) => (params?.name ? `${key}:${params.name}` : key) }),
}))

import Users from './Users.vue'
import { applyAuthStatus } from '../lib/authState'

const ACCOUNTS = [{ username: 'mom', role: 'member', resources: ['jellyfin'], twofa_enabled: false }]

function mountUsers(toast = vi.fn()) {
  return mount(Users, { global: { provide: { toast }, stubs: { SkeletonLoader: true, LoadFailure: true } } })
}
const refreshButton = (w) => w.findAll('button').find((b) => b.text() === 'common.refresh')

beforeEach(() => {
  vi.clearAllMocks()
  applyAuthStatus({ authenticated: true, username: 'admin', role: 'admin', can_manage: true })
  api.getUsers.mockResolvedValue({ users: [], count: 0, admins: 0 })
  api.listPanelAccounts.mockResolvedValue({ accounts: ACCOUNTS })
  api.getServices.mockResolvedValue({ groups: [{ group: 'Media', services: [{ id: 'jellyfin', name: 'Jellyfin' }] }] })
})

describe('Users refresh vs panel accounts', () => {
  it('still shows the account list when Refresh is pressed while it loads', async () => {
    let release
    api.listPanelAccounts.mockImplementationOnce(() => new Promise((resolve) => { release = resolve }))
    const wrapper = mountUsers()
    await flushPromises()
    await refreshButton(wrapper).trigger('click')
    release({ accounts: ACCOUNTS })
    await flushPromises()
    expect(wrapper.text()).toContain('mom')
    expect(wrapper.text()).not.toContain('common.loading')
    wrapper.unmount()
  })

  it('still confirms a member created while Refresh ran', async () => {
    let release
    api.createPanelAccount.mockImplementation(() => new Promise((resolve) => { release = resolve }))
    const toast = vi.fn()
    const wrapper = mountUsers(toast)
    await flushPromises()
    await wrapper.find('.accounts-head button').trigger('click')
    const form = wrapper.find('form.accounts-create')
    await form.find('input[maxlength="64"]').setValue('kid')
    await form.find('input[type="password"]').setValue('kid-passphrase-77')
    await form.trigger('submit')
    await refreshButton(wrapper).trigger('click')
    release({ ok: true, account: {} })
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('✅ accounts.created:kid')
    expect(wrapper.find('form.accounts-create').exists()).toBe(false)
    wrapper.unmount()
  })
})
