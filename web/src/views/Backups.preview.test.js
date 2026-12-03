/**
 * The rsync dry-run dialog fetches after it opens. Opening task B's preview
 * while task A's slower dry-run is still running must not show A's counts
 * under B's title (or flip B's dialog out of "loading" early).
 */
import { flushPromises, mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'

vi.mock('../api/client', () => ({
  getBackups: vi.fn(async () => ({ backups: [], root: '/b', total: 0 })),
  backupPostgres: vi.fn(),
  backupImmich: vi.fn(),
  backupConfigs: vi.fn(),
  getSchedulerJobs: vi.fn(async () => ({ jobs: [] })),
  getRsyncBinary: vi.fn(async () => ({ available: true, variant: 'rsync3', version: '3.4.1' })),
  rsyncPreview: vi.fn(),
  createSchedulerJob: vi.fn(),
  updateSchedulerJob: vi.fn(),
  deleteSchedulerJob: vi.fn(),
  runSchedulerJobNow: vi.fn(),
}))

const api = await import('../api/client')
const { setLocale } = await import('../i18n/index.js')
const Backups = (await import('./Backups.vue')).default

const job = (id, src) => ({ id, name: `task ${id}`, type: 'rsync', cron: '0 3 * * *', enabled: true, params: { src, dest: '/d' } })

describe('rsync dry-run dialog', () => {
  it('keeps the newest preview when an older one answers late', async () => {
    await setLocale('en')
    api.getSchedulerJobs.mockResolvedValue({ jobs: [job('a', '/slow'), job('b', '/fast')] })
    let releaseA
    api.rsyncPreview.mockImplementation((params) => (params.src === '/slow'
      ? new Promise((resolve) => { releaseA = resolve })
      : Promise.resolve({ creates: 2, updates: 0, deletes: 0, total: 2, samples: ['from-b'] })))
    const wrapper = mount(Backups, {
      global: { provide: { toast: () => {} }, stubs: { SkeletonLoader: true, LoadFailure: true, RouterLink: true } },
    })
    await flushPromises()

    const dryRuns = wrapper.findAll('button').filter((b) => b.text() === 'Dry run' || b.classes().includes('hide-m'))
    expect(dryRuns.length).toBe(2)
    await dryRuns[0].trigger('click')
    await dryRuns[1].trigger('click')
    await flushPromises()
    expect(wrapper.find('#backups-preview-title').text()).toContain('task b')
    expect(wrapper.find('.modal').text()).toContain('from-b')

    releaseA({ creates: 9, updates: 9, deletes: 9, total: 27, samples: ['from-a'] })
    await flushPromises()
    expect(wrapper.find('.modal').text()).toContain('from-b')
    expect(wrapper.find('.modal').text()).not.toContain('from-a')
    wrapper.unmount()
  })
})
