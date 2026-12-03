/**
 * Compose: Refresh (loadStacks) bumps stacksGeneration and selecting a stack
 * bumps composeGeneration. Neither may throw away a running action's reply or
 * release the busy flag a running stack job holds.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  createCompose: vi.fn(),
  getCompose: vi.fn(),
  getStackJob: vi.fn(),
  getStacks: vi.fn(),
  putCompose: vi.fn(),
  runStack: vi.fn(),
  validateCompose: vi.fn(),
}))

vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({
    t: (key, params = {}) => Object.entries(params).reduce(
      (text, [name, value]) => text.replace(`{${name}}`, value),
      key,
    ),
  }),
}))

import Compose from './Compose.vue'

const A = { id: 'a', name: 'A', status: 'ok', compose_path: '/s/a', path: '/s/a' }
const B = { id: 'b', name: 'B', status: 'ok', compose_path: '/s/b', path: '/s/b' }

function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

async function mountCompose(toast) {
  const wrapper = mount(Compose, {
    global: { provide: { toast }, stubs: { SkeletonLoader: true, LoadFailure: true } },
  })
  await flushPromises()
  return wrapper
}

const btn = (wrapper, text) => wrapper.findAll('button').find((b) => b.text() === text)
const rows = (wrapper) => wrapper.findAll('tbody tr')

beforeEach(() => {
  api.getStacks.mockResolvedValue({ stacks: [A, B] })
  api.getCompose.mockImplementation(async (id) => ({ content: `# ${id}`, path: `/s/${id}/compose.yaml` }))
  api.getStackJob.mockResolvedValue({ running: true, log: 'pulling' })
  vi.spyOn(window, 'confirm').mockReturnValue(true)
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.clearAllMocks()
})

describe('Compose actions vs Refresh and stack selection', () => {
  it('watches the job of an Up that was answered after a Refresh', async () => {
    const toast = vi.fn()
    const wrapper = await mountCompose(toast)
    const up = deferred()
    api.runStack.mockReturnValue(up.promise)
    await rows(wrapper)[0].findAll('button')[0].trigger('click')
    await btn(wrapper, 'common.refresh').trigger('click')
    await flushPromises()
    up.resolve({ ok: true, message: 'queued', job_id: 'j1' })
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('🚀 queued')
    expect(api.getStackJob).toHaveBeenCalledWith('j1')
    expect(rows(wrapper)[0].findAll('button')[0].attributes('disabled')).toBeDefined()
    wrapper.unmount()
  })

  it('keeps Up/Down disabled while a job runs when another stack is selected', async () => {
    const wrapper = await mountCompose(vi.fn())
    api.runStack.mockResolvedValue({ ok: true, message: 'queued', job_id: 'j1' })
    await rows(wrapper)[0].findAll('button')[0].trigger('click')
    await flushPromises()
    expect(rows(wrapper)[1].findAll('button')[2].attributes('disabled')).toBeDefined()
    await rows(wrapper)[1].trigger('click')
    await flushPromises()
    expect(api.getCompose).toHaveBeenCalledWith('b')
    // The job is still running: a second Up/Down must not be possible.
    expect(rows(wrapper)[1].findAll('button')[2].attributes('disabled')).toBeDefined()
    wrapper.unmount()
  })

  it('reports a save that finished after another stack was selected', async () => {
    const toast = vi.fn()
    const wrapper = await mountCompose(toast)
    await rows(wrapper)[0].trigger('click')
    await flushPromises()
    const put = deferred()
    api.putCompose.mockReturnValue(put.promise)
    await btn(wrapper, 'common.save').trigger('click')
    expect(api.putCompose).toHaveBeenCalledWith('a', '# a', true)
    await rows(wrapper)[1].trigger('click')
    await flushPromises()
    put.resolve({ ok: true, message: 'written', backup: '/s/a/compose.yaml.bak' })
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('✅ compose.saved')
    // The message belongs to stack A, not the B editor now on screen.
    expect(wrapper.text()).not.toContain('compose.yaml.bak')
    expect(btn(wrapper, 'common.save').attributes('disabled')).toBeUndefined()
    wrapper.unmount()
  })

  it('closes the create dialog when Refresh ran during the create', async () => {
    const toast = vi.fn()
    const wrapper = await mountCompose(toast)
    await btn(wrapper, 'compose.new_stack').trigger('click')
    await wrapper.find('input[placeholder="my-app"]').setValue('c')
    const made = deferred()
    api.createCompose.mockReturnValue(made.promise)
    await btn(wrapper, 'compose.create_save').trigger('click')
    await btn(wrapper, 'common.refresh').trigger('click')
    await flushPromises()
    made.resolve({ ok: true, id: 'c' })
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('✅ compose.created')
    expect(btn(wrapper, 'compose.create_save')).toBeUndefined()
    wrapper.unmount()
  })
})
