/**
 * Files: Refresh and every navigation (crumb, folder, root) bump listRequest.
 * An upload/delete batch or FileBrowser start running across one must finish
 * against the folder it started in and report, not stop half-way in silence.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  deleteFile: vi.fn(),
  ensureFileBrowser: vi.fn(),
  getFilesOverview: vi.fn(),
  listFiles: vi.fn(),
  makeDirectory: vi.fn(),
  renameFile: vi.fn(),
  stopFileBrowser: vi.fn(),
  uploadFile: vi.fn(),
}))

vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key) => key }),
}))

import Files from './Files.vue'

const ROOT = { id: 'home', name: 'Home', path: '/Users/a' }
const SUB = { name: 'sub', path: '/Users/a/sub', is_dir: true, is_file: false, size: 0, mtime: 0, mode: '0755' }
const F1 = { name: 'x.txt', path: '/Users/a/x.txt', is_dir: false, is_file: true, size: 1, mtime: 0, mode: '0644' }
const F2 = { name: 'y.txt', path: '/Users/a/y.txt', is_dir: false, is_file: true, size: 1, mtime: 0, mode: '0644' }

function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

async function mountFiles(toast) {
  const wrapper = mount(Files, { global: { provide: { toast } } })
  await wrapper.find('button.primary').trigger('click')
  await flushPromises()
  return wrapper
}

const btn = (wrapper, text) => wrapper.findAll('button').find((b) => b.text() === text)

beforeEach(() => {
  api.getFilesOverview.mockResolvedValue({ roots: [ROOT], filebrowser: {} })
  api.listFiles.mockImplementation(async (path) => (path === SUB.path
    ? { path: SUB.path, root: ROOT.path, root_id: 'home', count: 0, items: [], crumbs: [] }
    : { path: ROOT.path, root: ROOT.path, root_id: 'home', count: 3, items: [SUB, F1, F2], crumbs: [] }))
  vi.spyOn(window, 'confirm').mockReturnValue(true)
  vi.spyOn(window, 'open').mockImplementation(() => null)
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.clearAllMocks()
})

describe('Files actions across navigation', () => {
  it('uploads every file of a batch into the folder it started in', async () => {
    const toast = vi.fn()
    const wrapper = await mountFiles(toast)
    const first = deferred()
    const targets = []
    api.uploadFile.mockImplementation((fd) => {
      targets.push(fd.get('path'))
      return targets.length === 1 ? first.promise : Promise.resolve({ ok: true })
    })
    const input = wrapper.find('input[type="file"]')
    Object.defineProperty(input.element, 'files', {
      configurable: true,
      value: [new File(['a'], 'a.txt'), new File(['b'], 'b.txt')],
    })
    await input.trigger('change')
    // Open a sub-folder while the first file is still uploading.
    await wrapper.findAll('td.name-cell').find((c) => c.text().includes('sub')).trigger('click')
    await flushPromises()
    first.resolve({ ok: true })
    await flushPromises()
    expect(targets).toEqual([ROOT.path, ROOT.path])
    expect(toast).toHaveBeenCalledWith('✅ 2/2')
    wrapper.unmount()
  })

  it('finishes a batch delete when Refresh runs during it', async () => {
    const toast = vi.fn()
    const wrapper = await mountFiles(toast)
    const boxes = wrapper.findAll('tbody input[type="checkbox"]')
    await boxes[1].setValue(true)
    await boxes[2].setValue(true)
    const first = deferred()
    api.deleteFile.mockReturnValueOnce(first.promise).mockResolvedValueOnce({ ok: true })
    await wrapper.find('button.danger').trigger('click')
    await btn(wrapper, 'common.refresh').trigger('click')
    await flushPromises()
    first.resolve({ ok: true })
    await flushPromises()
    expect(api.deleteFile).toHaveBeenCalledTimes(2)
    expect(api.deleteFile).toHaveBeenLastCalledWith(F2.path, 'home')
    expect(toast).toHaveBeenCalledWith('✅ 2/2')
    wrapper.unmount()
  })

  it('opens FileBrowser when Refresh ran while it was starting', async () => {
    const toast = vi.fn()
    const wrapper = await mountFiles(toast)
    const ensure = deferred()
    api.ensureFileBrowser.mockReturnValue(ensure.promise)
    await btn(wrapper, 'files.open_full').trigger('click')
    await btn(wrapper, 'common.refresh').trigger('click')
    await flushPromises()
    ensure.resolve({ ok: true, started: true, url: 'http://127.0.0.1:8125' })
    await flushPromises()
    expect(window.open).toHaveBeenCalledWith('http://127.0.0.1:8125', '_blank', 'noopener')
    expect(toast).toHaveBeenCalledWith('files.fb_started')
    wrapper.unmount()
  })

  it('still stops a batch when the panel is closed', async () => {
    const toast = vi.fn()
    const wrapper = await mountFiles(toast)
    const boxes = wrapper.findAll('tbody input[type="checkbox"]')
    await boxes[1].setValue(true)
    await boxes[2].setValue(true)
    const first = deferred()
    api.deleteFile.mockReturnValueOnce(first.promise).mockResolvedValueOnce({ ok: true })
    await wrapper.find('button.danger').trigger('click')
    await btn(wrapper, 'files.close_panel').trigger('click')
    first.resolve({ ok: true })
    await flushPromises()
    expect(api.deleteFile).toHaveBeenCalledTimes(1)
    wrapper.unmount()
  })
})
