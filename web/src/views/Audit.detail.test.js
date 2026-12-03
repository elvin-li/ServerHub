/**
 * Audit rows carry extra fields beyond the fixed columns, and some are lists
 * of records (the UPS drill writes `steps=[{kind,id,running}]`). The detail
 * cell used to interpolate them with String(), printing
 * "steps=[object Object],[object Object]" — the one place on the page that
 * says what the drill would have stopped.
 */
import { describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({ getAuthAudit: vi.fn() }))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))

import Audit from './Audit.vue'

describe('Audit detail column', () => {
  it('shows nested values as JSON instead of [object Object]', async () => {
    api.getAuthAudit.mockResolvedValue({
      entries: [{
        ts: '2026-12-01T10:00:00Z',
        event: 'ups_policy_drill',
        username: 'admin',
        outcome: 'success',
        steps: [{ kind: 'vm', id: 'win11', running: true }],
        targets: ['win11', 'nas'],
      }],
      retained_lines: 1,
    })
    const wrapper = mount(Audit, {
      global: { provide: { toast: vi.fn() }, stubs: { SkeletonLoader: true, LoadFailure: true } },
    })
    await flushPromises()
    const text = wrapper.text()
    expect(text).not.toContain('[object Object]')
    expect(text).toContain('steps=[{"kind":"vm","id":"win11","running":true}]')
    expect(text).toContain('targets=["win11","nas"]')

    // The filter box searches the same text.
    await wrapper.find('input[type="text"]').setValue('win11')
    expect(wrapper.findAll('tbody tr').length).toBe(1)
    wrapper.unmount()
  })
})
