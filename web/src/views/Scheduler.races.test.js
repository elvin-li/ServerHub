/**
 * Scheduler page races and stale DOM state.
 *
 * - The run-history dialog fetches after it opens; opening job B while job
 *   A's slower history is still in flight must not show A's runs under B's
 *   title.
 * - A failed enable/disable toggle re-reads the list, but the reloaded row
 *   carries the same `enabled` value as before, so Vue does not re-patch the
 *   checkbox: it kept showing the state the server refused.
 * - Overlapping job-list reads (a toggle's reload racing the running-jobs
 *   poll) must not let the older reply overwrite the newer one.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

vi.mock('../api/client', () => ({
  createSchedulerJob: vi.fn(),
  deleteSchedulerJob: vi.fn(),
  enableSchedulerJob: vi.fn(),
  getScheduler: vi.fn(async () => ({ timers: [] })),
  getSchedulerJobRuns: vi.fn(),
  getSchedulerJobs: vi.fn(),
  runSchedulerJobNow: vi.fn(),
  updateSchedulerJob: vi.fn(),
}))

const api = await import('../api/client')
const Scheduler = (await import('./Scheduler.vue')).default

function deferred() {
  let resolve
  let reject
  const promise = new Promise((res, rej) => { resolve = res; reject = rej })
  return { promise, resolve, reject }
}

function jobs(...rows) {
  return { jobs: rows, system: [] }
}

function mountScheduler() {
  return mount(Scheduler, {
    attachTo: document.body,
    global: {
      provide: { toast: vi.fn() },
      stubs: { SkeletonLoader: true, LoadFailure: true, ScheduleJobForm: true, RouterLink: true },
    },
  })
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.stubGlobal('confirm', () => true)
})

afterEach(() => {
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

describe('Scheduler run history', () => {
  it('ignores a slower history reply for a job the operator already left', async () => {
    api.getSchedulerJobs.mockResolvedValue(jobs(
      { id: 'a', name: 'alpha', type: 'shell', cron: '* * * * *', enabled: true },
      { id: 'b', name: 'beta', type: 'shell', cron: '* * * * *', enabled: true },
    ))
    const slowA = deferred()
    api.getSchedulerJobRuns.mockImplementation((id) => (id === 'a'
      ? slowA.promise
      : Promise.resolve({ runs: [{ status: 'ok', ts: 1, tail: 'from-beta' }] })))
    const wrapper = mountScheduler()
    await flushPromises()

    // The second button in each job row opens its run history.
    const buttons = wrapper.findAll('tbody tr').map((tr) => tr.findAll('button'))
    await buttons[0][1].trigger('click')
    await buttons[1][1].trigger('click')
    await flushPromises()
    expect(wrapper.find('.modal').text()).toContain('from-beta')

    slowA.resolve({ runs: [{ status: 'ok', ts: 1, tail: 'from-alpha' }] })
    await flushPromises()
    expect(wrapper.find('.modal').text()).toContain('from-beta')
    expect(wrapper.find('.modal').text()).not.toContain('from-alpha')
    wrapper.unmount()
  })
})

describe('Scheduler enable toggle', () => {
  it('puts the checkbox back when the server refuses the change', async () => {
    api.getSchedulerJobs.mockResolvedValue(jobs(
      { id: 'a', name: 'alpha', type: 'shell', cron: '* * * * *', enabled: true },
    ))
    api.enableSchedulerJob.mockRejectedValue(new Error('nope'))
    const wrapper = mountScheduler()
    await flushPromises()

    const box = wrapper.find('tbody input[type="checkbox"]')
    expect(box.element.checked).toBe(true)
    await box.setValue(false)
    await flushPromises()

    expect(api.enableSchedulerJob).toHaveBeenCalledWith('a', false)
    expect(wrapper.find('tbody input[type="checkbox"]').element.checked).toBe(true)
    wrapper.unmount()
  })
})

describe('Scheduler job list reads', () => {
  it('does not let an older, slower list reply overwrite a newer one', async () => {
    const first = deferred()
    api.getSchedulerJobs
      .mockImplementationOnce(() => Promise.resolve(jobs(
        { id: 'a', name: 'alpha', type: 'shell', cron: '* * * * *', enabled: true },
      )))
      .mockImplementationOnce(() => first.promise)
      .mockImplementationOnce(() => Promise.resolve(jobs(
        { id: 'a', name: 'alpha', type: 'shell', cron: '* * * * *', enabled: false },
      )))
    api.enableSchedulerJob.mockResolvedValue({ ok: true })
    const wrapper = mountScheduler()
    await flushPromises()

    // Older read: started before the toggle and still outstanding.
    wrapper.vm.$.setupState.loadJobs()
    await flushPromises()
    // Toggle off; its reload (newer) answers first with enabled:false.
    await wrapper.find('tbody input[type="checkbox"]').setValue(false)
    await flushPromises()
    expect(wrapper.find('tbody input[type="checkbox"]').element.checked).toBe(false)

    first.resolve(jobs({ id: 'a', name: 'alpha', type: 'shell', cron: '* * * * *', enabled: true }))
    await flushPromises()
    expect(wrapper.find('tbody input[type="checkbox"]').element.checked).toBe(false)
    wrapper.unmount()
  })
})
