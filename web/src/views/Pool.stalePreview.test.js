/**
 * Pool preview: the next-write target and summary depend on the placement
 * policy, so a preview must not stay on screen (or land) after the policy
 * select changed: Save would then write a policy the preview never described.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  clearStoragePool: vi.fn(),
  getStoragePool: vi.fn(),
  planStoragePool: vi.fn(),
  saveStoragePool: vi.fn(),
}))

vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))

import Pool from './Pool.vue'

const vol = (mount, avail) => ({ mount, disk_id: 'd', filesystem: 'APFS', total_gb: 100, used_gb: 100 - avail, avail_gb: avail, pct: 100 - avail })

function view() {
  return {
    configured: true, name: 'pool', policy: 'most-free', min_free_gb: 0,
    members: [vol('/Volumes/A', 60), vol('/Volumes/B', 30)], unassigned: [], missing_members: [],
    summary: { total_gb: 200, used_gb: 110, avail_gb: 90, pct: 55, member_count: 2 },
    next_write_target: '/Volumes/A', fault_model: [],
    policies: ['most-free', 'least-used-pct', 'round-robin'], union: {},
  }
}

function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

const btn = (w, text) => w.findAll('button').find((b) => b.text() === text)
const target = (w) => w.find('.v.mono').text()

beforeEach(() => {
  api.getStoragePool.mockResolvedValue(view())
})

afterEach(() => { vi.clearAllMocks() })

describe('Pool preview vs policy', () => {
  it('drops a shown preview when the policy changes', async () => {
    const w = mount(Pool, { global: { provide: { toast: vi.fn() } } })
    await flushPromises()
    api.planStoragePool.mockResolvedValue({ ...view(), next_write_target: '/Volumes/B' })
    await btn(w, 'pool.preview').trigger('click')
    await flushPromises()
    expect(target(w)).toBe('/Volumes/B')
    await w.find('#pool-policy').setValue('round-robin')
    await flushPromises()
    expect(target(w)).toBe('/Volumes/A')
    w.unmount()
  })

  it('ignores a preview reply for a policy no longer selected', async () => {
    const w = mount(Pool, { global: { provide: { toast: vi.fn() } } })
    await flushPromises()
    const plan = deferred()
    api.planStoragePool.mockReturnValue(plan.promise)
    await btn(w, 'pool.preview').trigger('click')
    await w.find('#pool-policy').setValue('round-robin')
    plan.resolve({ ...view(), next_write_target: '/Volumes/B' })
    await flushPromises()
    expect(target(w)).toBe('/Volumes/A')
    expect(btn(w, 'pool.preview').attributes('disabled')).toBeUndefined()
    w.unmount()
  })
})
