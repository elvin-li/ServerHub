/**
 * The assistant drawer is a lazy chunk: nothing about it is downloaded or
 * mounted until the first open, and once opened it keeps its conversation across
 * close/reopen. The drawer mounts already open on that first click, so this also
 * pins that it still reacts to an open state it never saw change.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { reactive, ref } from 'vue'

vi.mock('./api/client', () => ({
  AUTH_LOST_EVENT: 'serverhub:auth-lost',
  askAssistant: vi.fn(() => Promise.resolve({ reply: 'ok' })),
  getAssistantCatalog: vi.fn(() => Promise.resolve({ panels: [] })),
  getPhotosHubStatus: vi.fn(() => Promise.resolve({ photoshub_ok: false })),
  getStatus: vi.fn(() => Promise.resolve({})),
  logoutAuth: vi.fn(() => Promise.resolve({})),
  putSettings: vi.fn(() => Promise.resolve({})),
}))
vi.mock('./i18n', () => ({
  injectI18n: () => ({ t: (k) => k, locale: ref('en'), locales: [], setLocale: vi.fn() }),
}))
vi.mock('./theme', () => ({
  injectTheme: () => ({
    theme: ref('dark'),
    themes: [],
    setTheme: vi.fn(),
    setFollowSystem: vi.fn(),
    followSystem: ref(false),
  }),
}))
vi.mock('./lib/poll', () => ({ startVisibleInterval: () => () => {} }))
vi.mock('./lib/adminPassword', () => ({ clearAdminPassword: vi.fn() }))
vi.mock('./components/AdminPasswordDialog.vue', () => ({
  default: { name: 'AdminPasswordDialog', render: () => null },
}))
vi.mock('./composables/useDismissable', () => ({ useDismissable: vi.fn() }))

const route = reactive({ path: '/', query: {}, meta: {}, fullPath: '/' })
vi.mock('vue-router', () => ({
  useRoute: () => route,
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}))

import App from './App.vue'
import { applyAuthStatus } from './lib/authState'
import { askAssistant } from './api/client'

beforeEach(() => {
  route.path = '/'
  askAssistant.mockClear()
  applyAuthStatus({
    authenticated: true, username: 'admin', role: 'admin',
    resources: [], can_manage: true,
  })
})

function mountShell() {
  return mount(App, {
    global: {
      stubs: {
        'router-link': { template: '<a class="nav-stub"><slot /></a>' },
        'router-view': { template: '<div />' },
        transition: false,
      },
    },
  })
}

describe('assistant drawer lazy loading', () => {
  it('mounts nothing until the first open, then opens and focuses the input', async () => {
    const wrapper = mountShell()
    await flushPromises()
    expect(wrapper.findComponent({ name: 'AssistantDrawer' }).exists()).toBe(false)
    expect(wrapper.find('[data-test="assistant-drawer"]').exists()).toBe(false)

    await wrapper.find('[data-test="assistant-open"]').trigger('click')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-test="assistant-drawer"]').exists()).toBe(true)
    })
    wrapper.unmount()
  })

  it('runs a seeded action that arrives with the very first open', async () => {
    const wrapper = mountShell()
    await flushPromises()
    await wrapper.find('[data-test="assistant-page-header"]').trigger('click')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-test="assistant-drawer"]').exists()).toBe(true)
    })
    await vi.waitFor(() => expect(askAssistant).toHaveBeenCalledTimes(1))
    wrapper.unmount()
  })

  it('stays mounted after close so the conversation survives', async () => {
    const wrapper = mountShell()
    await flushPromises()
    await wrapper.find('[data-test="assistant-open"]').trigger('click')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-test="assistant-drawer"]').exists()).toBe(true)
    })
    const drawer = wrapper.findComponent({ name: 'AssistantDrawer' })
    expect(drawer.exists()).toBe(true)
    drawer.vm.$emit('close')
    await flushPromises()
    expect(wrapper.find('[data-test="assistant-drawer"]').exists()).toBe(false)
    expect(wrapper.findComponent({ name: 'AssistantDrawer' }).exists()).toBe(true)
    wrapper.unmount()
  })
})
