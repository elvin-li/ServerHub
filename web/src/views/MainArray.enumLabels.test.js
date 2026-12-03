/**
 * Volume kind badges and the Cache/System|Data badge go through the
 * dictionary (they printed `system` / `external` / `Cache/System` / `Data`).
 */
import { describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getSmartOverview: vi.fn(),
  getStorage: vi.fn(),
  getThresholds: vi.fn(),
  manageStorageDevice: vi.fn(),
  setDiskPower: vi.fn(),
  startSmartTest: vi.fn(),
}))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({
    // Params are appended so a translated value passed *into* a message is visible.
    t: (key, params = {}) => [key, ...Object.values(params)].join('|'),
  }),
}))
vi.mock('../lib/poll', () => ({ startVisibleInterval: () => () => {} }))

import MainArray from './MainArray.vue'

describe('MainArray enum labels', () => {
  it('translates the data-device role badge and the volume kind', async () => {
    api.getStorage.mockResolvedValue({
      array: {
        status: 'started',
        disk_count: 2,
        devices: [
          { id: 'disk3', name: 'Internal', kind: 'system', filesystem: 'APFS', total_gb: 500, used_gb: 100, avail_gb: 400 },
          { id: 'disk4', name: 'Backup', kind: 'external', filesystem: 'APFS', total_gb: 1000, used_gb: 10, avail_gb: 990 },
        ],
      },
      totals: {},
      volumes: [
        { mount: '/Volumes/B', kind: 'external', filesystem: 'APFS', total_gb: 1000, used_gb: 10, avail_gb: 990, disk_id: 'disk4s1' },
      ],
      disks: [],
      power_disks: [],
      managed: { volumes: [], fs_types: [] },
    })
    const w = mount(MainArray, {
      global: { provide: { toast: vi.fn() }, stubs: { SkeletonLoader: true, LoadFailure: true } },
    })
    await flushPromises()
    const text = w.text()
    expect(text).toContain('main_extra.kind_cache_system')
    expect(text).toContain('main_extra.kind_data')
    expect(text).toContain('main_extra.array_state|main_extra.array_started')
    expect(text).toContain('main_extra.vol_system')
    expect(text).toContain('main_extra.vol_external')
    expect(text).not.toMatch(/Cache\/System|\bexternal\b/)
    w.unmount()
  })
})
