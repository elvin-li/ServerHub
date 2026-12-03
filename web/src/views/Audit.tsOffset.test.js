/**
 * hub/audit.py stamps entries with strftime "%Y-%m-%dT%H:%M:%S%z", which
 * gives an offset without a colon ("+0800"). That is outside the ECMAScript
 * date-time string format, so only engines with a lenient fallback parser
 * (V8) read it; a strict parser returns Invalid Date and the time column of
 * every audit row came out blank. The view now writes the offset as "+08:00".
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({ getAuthAudit: vi.fn() }))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({ injectI18n: () => ({ t: (key) => key }) }))

import Audit from './Audit.vue'

// Spec-only parser: anything outside the ECMAScript date-time string format
// is Invalid Date, as a strict engine would answer.
const RealDate = Date
const SPEC = /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})?)?$/
class StrictDate extends RealDate {
  constructor(...args) {
    if (args.length === 1 && typeof args[0] === 'string' && !SPEC.test(args[0])) super(NaN)
    else super(...args)
  }
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('Audit timestamps', () => {
  it('reads strftime %z offsets on a strict date parser', async () => {
    vi.stubGlobal('Date', StrictDate)
    api.getAuthAudit.mockResolvedValue({
      entries: [{ ts: '2026-12-01T10:00:00+0800', event: 'login', username: 'admin', outcome: 'success' }],
      retained_lines: 1,
    })
    const wrapper = mount(Audit, {
      global: { provide: { toast: vi.fn() }, stubs: { SkeletonLoader: true, LoadFailure: true } },
    })
    await flushPromises()
    const cell = wrapper.find('tbody tr td').text()
    expect(cell).toBe(new RealDate('2026-12-01T10:00:00+08:00').toLocaleString())
    wrapper.unmount()
  })
})
