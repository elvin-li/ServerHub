/**
 * The rsync dry-run result describes the parameters it was run with. Editing
 * the source, destination, direction, excludes or the delete switch afterwards
 * left the old counts on screen — "0 deletions" stayed up after the operator
 * turned on delete or pointed the task at another destination, right above
 * the Save button. Any parameter change now drops the result (and ignores a
 * dry-run still in flight for the old parameters).
 */
import { describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({ getStacks: vi.fn(), rsyncPreview: vi.fn() }))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({
    t: (key, params = {}) => Object.entries(params).reduce((text, [n, v]) => text.replace(`{${n}}`, v), key),
  }),
}))

import ScheduleJobForm from './ScheduleJobForm.vue'

const JOB = { id: 'r1', name: 'offsite', type: 'rsync', cron: '30 3 * * *', enabled: true, params: { src: '/a', dest: '/b' } }

function mountForm() {
  return mount(ScheduleJobForm, { props: { job: JOB, allowedTypes: ['rsync'] } })
}

const previewButton = (w) => w.findAll('button').find((b) => b.text() === 'sched.rsync_preview')

describe('ScheduleJobForm rsync preview', () => {
  it('drops the dry-run result once a parameter changes', async () => {
    api.rsyncPreview.mockResolvedValue({ creates: 1, updates: 0, deletes: 0, total: 1, samples: ['>f+++ new.txt'] })
    const w = mountForm()
    await flushPromises()
    await previewButton(w).trigger('click')
    await flushPromises()
    expect(w.text()).toContain('new.txt')

    await w.find('input[aria-label="sched.rsync_delete"]').setValue(true)
    await flushPromises()
    expect(w.text()).not.toContain('new.txt')
    w.unmount()
  })

  it('ignores a dry-run that answers after the parameters changed', async () => {
    let release
    api.rsyncPreview.mockImplementation(() => new Promise((resolve) => { release = resolve }))
    const w = mountForm()
    await flushPromises()
    await previewButton(w).trigger('click')
    await w.find('input[aria-label="sched.rsync_dest"]').setValue('/elsewhere')
    release({ creates: 1, updates: 0, deletes: 0, total: 1, samples: ['>f+++ old-dest.txt'] })
    await flushPromises()
    expect(w.text()).not.toContain('old-dest.txt')
    // The button is usable again for the new parameters.
    expect(previewButton(w).attributes('disabled')).toBeUndefined()
    w.unmount()
  })
})
