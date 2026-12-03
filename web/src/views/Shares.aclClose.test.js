/**
 * Closing the share sheet while a per-user ACL write runs: the write still
 * changes the folder, so its success or (more important) its refusal must be
 * reported, without its read-back landing in a later sheet.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  createShare: vi.fn(),
  getShares: vi.fn(),
  getShareAcl: vi.fn(),
  openSharingSettings: vi.fn(),
  removeShare: vi.fn(),
  setShareAcl: vi.fn(),
  setSystemSharing: vi.fn(),
  updateShare: vi.fn(),
}))

vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))

import Shares from './Shares.vue'

const SHARE = { record_name: 'Media', name: 'Media', smb_name: 'Media', path: '/Users/a/Media', shared: true }
const ACL = {
  path: '/Users/a/Media', owner: 'a', entries: [],
  users: [{ username: 'a', uid: 502 }, { username: 'guest', uid: 503 }],
}

function deferred() {
  let resolve, reject
  const promise = new Promise((res, rej) => { resolve = res; reject = rej })
  return { promise, resolve, reject }
}

async function openSheet() {
  api.getShares.mockResolvedValue({ host: { name: 'Mac' }, system_services: [], smb: [SHARE], file_services: [] })
  api.getShareAcl.mockResolvedValue(ACL)
  const toast = vi.fn()
  const wrapper = mount(Shares, { global: { provide: { toast } } })
  await flushPromises()
  await wrapper.findAll('button').find((b) => b.text().includes('shares.edit_action')).trigger('click')
  await flushPromises()
  return { wrapper, toast }
}

beforeEach(() => { vi.clearAllMocks() })

describe('ACL write vs closing the sheet', () => {
  it('reports a refused write that finished after the sheet closed', async () => {
    const { wrapper, toast } = await openSheet()
    const write = deferred()
    api.setShareAcl.mockReturnValue(write.promise)
    await wrapper.findAll('.acl-user-row select')[1].setValue('readwrite')
    await wrapper.find('.sheet-cancel').trigger('click')
    write.reject(new Error('chmod refused'))
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('❌ chmod refused')
    expect(api.getShareAcl).toHaveBeenCalledTimes(1)
    wrapper.unmount()
  })

  it('reports a successful write after close without filling the next sheet', async () => {
    const { wrapper, toast } = await openSheet()
    const write = deferred()
    api.setShareAcl.mockReturnValue(write.promise)
    await wrapper.findAll('.acl-user-row select')[1].setValue('read')
    await wrapper.find('.sheet-cancel').trigger('click')
    await wrapper.findAll('button').find((b) => b.text().includes('shares.edit_action')).trigger('click')
    await flushPromises()
    write.resolve({ ...ACL, entries: [{ index: 0, kind: 'user', name: 'guest', effect: 'allow', level: 'read', inherited: false }] })
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('✅ shares.acl_saved')
    // The reopened sheet shows its own fresh read (no entries), not the old reply merged in.
    expect(wrapper.find('.acl-entries').exists()).toBe(false)
    wrapper.unmount()
  })
})
