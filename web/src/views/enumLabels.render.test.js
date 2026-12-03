/**
 * Bare backend tokens (alert level/event, audit outcome, compose stack status)
 * used to be printed as-is, so zh-CN and ja users read English in these
 * tables. The i18n mock returns the key, so the assertions name the key each
 * token must go through.
 */
import { describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getAlerts: vi.fn(),
  forceAlertCheck: vi.fn(),
  testNotify: vi.fn(),
  getAuthAudit: vi.fn(),
  getStacks: vi.fn(),
  getBrewServices: vi.fn(),
  brewAction: vi.fn(),
  getCompose: vi.fn(),
  getStackJob: vi.fn(),
  runStack: vi.fn(),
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

import Alerts from './Alerts.vue'
import Audit from './Audit.vue'
import Brew from './Brew.vue'
import Compose from './Compose.vue'

const STUBS = { SkeletonLoader: true, LoadFailure: true, RouterLink: true }
const mountPage = async (page) => {
  const w = mount(page, { global: { provide: { toast: vi.fn() }, stubs: STUBS } })
  await flushPromises()
  return w
}

describe('translated enum tokens', () => {
  it('Alerts shows the level and event through the dictionary', async () => {
    api.getAlerts.mockResolvedValue({
      alerts: [
        { t: 1, name: 'svc-a', level: 'down', event: 'problem', kind: 'service' },
        { t: 2, name: 'svc-b', level: 'ok', event: 'resolved', kind: 'service' },
      ],
    })
    const w = await mountPage(Alerts)
    const text = w.find('tbody').text()
    expect(text).toContain('services.state_down')
    expect(text).toContain('services.state_ok')
    expect(text).toContain('alerts.event_problem')
    expect(text).toContain('alerts.event_resolved')
    expect(text).not.toMatch(/\b(problem|resolved)\b/)
    w.unmount()
  })

  it('Audit shows the outcome through the dictionary', async () => {
    api.getAuthAudit.mockResolvedValue({
      entries: [
        { ts: 1, event: 'login', username: 'a', outcome: 'success' },
        { ts: 2, event: 'login', username: 'b', outcome: 'failure' },
      ],
      retained_lines: 2,
    })
    const w = await mountPage(Audit)
    const text = w.find('tbody').text()
    expect(text).toContain('audit.outcome_success')
    expect(text).toContain('audit.outcome_failure')
    expect(text).not.toMatch(/\b(success|failure)\b/)
    // the filter also finds the row by the word the user can read
    await w.find('input[type="text"]').setValue('audit.outcome_failure')
    expect(w.find('tbody').text()).not.toContain('audit.outcome_success')
    expect(w.find('tbody').text()).toContain('audit.outcome_failure')
    w.unmount()
  })

  it('Compose maps the stack status tokens', async () => {
    api.getStacks.mockResolvedValue({
      stacks: [
        { id: 'a', name: 'A', status: 'ok', path: '/x/a' },
        { id: 'b', name: 'B', status: 'exists', path: '/x/b' },
        { id: 'c', name: 'C', status: 'idle', path: '/x/c' },
      ],
    })
    const w = await mountPage(Compose)
    const badges = w.findAll('tbody .badge').map((b) => b.text())
    expect(badges).toEqual(['common.running', 'common.stopped', 'compose.status_idle'])
    w.unmount()
  })

  it('Brew names the service status tokens and keeps an unknown one', async () => {
    api.getBrewServices.mockResolvedValue({
      services: [
        { name: 'redis', status: 'started', state: 'ok' },
        { name: 'nginx', status: 'none', state: 'stopped' },
        { name: 'odd', status: 'frozen', state: 'warn' },
      ],
    })
    const w = await mountPage(Brew)
    const badges = w.findAll('tbody .badge').map((b) => b.text())
    expect(badges).toEqual(['brew.st_started', 'brew.st_none', 'frozen'])
    w.unmount()
  })
})
