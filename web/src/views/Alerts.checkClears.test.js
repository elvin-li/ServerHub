/**
 * "Check now" re-reads the alert list after forcing a check, but left the
 * failure banner of an earlier failed read on screen above the fresh rows,
 * so the page claimed the alert list could not be loaded right after it was.
 */
import { describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({ getAlerts: vi.fn(), forceAlertCheck: vi.fn(), testNotify: vi.fn() }))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))
vi.mock('../lib/poll', () => ({ startVisibleInterval: () => () => {} }))

import Alerts from './Alerts.vue'

describe('Alerts check now', () => {
  it('clears the failure banner once its re-read succeeds', async () => {
    api.getAlerts
      .mockRejectedValueOnce(new Error('panel down'))
      .mockResolvedValue({ alerts: [{ t: 1, level: 'warn', name: 'disk', event: 'high', message: '91%' }] })
    api.forceAlertCheck.mockResolvedValue({ emitted: [] })
    const wrapper = mount(Alerts, {
      global: { provide: { toast: vi.fn() }, stubs: { SkeletonLoader: true, LoadFailure: { props: ['detail'], template: '<div class="lf">{{ detail }}</div>' }, RouterLink: true } },
    })
    await flushPromises()
    expect(wrapper.find('.lf').exists()).toBe(true)

    await wrapper.findAll('button').find((b) => b.text() === 'alerts.check_now').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('disk')
    expect(wrapper.find('.lf').exists()).toBe(false)
    wrapper.unmount()
  })
})
