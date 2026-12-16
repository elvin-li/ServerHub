/**
 * Process telemetry strip, group ordering, RSS/CPU sorting & MicroSparkline tests.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  adoptService: vi.fn(),
  bulkServiceAction: vi.fn(),
  doAction: vi.fn(),
  forgetServiceScript: vi.fn(),
  getServiceDetail: vi.fn(),
  getServiceLogs: vi.fn(),
  getServices: vi.fn(),
  getServiceUninstallPreview: vi.fn(),
  serviceProbeAction: vi.fn(),
  setServiceHidden: vi.fn(),
  uninstallService: vi.fn(),
  updateServiceOverride: vi.fn(),
  updateServicePolicy: vi.fn(),
  reconcileServices: vi.fn(),
  updateServiceScript: vi.fn(),
}))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key) => key, errText: (v) => String(v), locale: { value: 'en' } }),
}))
vi.mock('../lib/poll', () => ({ startVisibleInterval: () => () => {} }))

import Services from './Services.vue'
import MicroSparkline from '../components/MicroSparkline.vue'

const MOUNT = {
  global: {
    provide: { toast: vi.fn() },
    stubs: { RouterLink: { template: '<a><slot /></a>' } },
  },
}

const TELEMETRY_STATUS = {
  ts: '12:00:00',
  engine_up: true,
  service_total: 3,
  counts: { ok: 3, warn: 0, down: 0, stopped: 0 },
  problems: [],
  links: [],
  telemetry: {
    managed_rss_bytes: 500 * 1048576,
    managed_cpu_pct: 4.5,
    active_pids: 3,
    group_memory: [
      { group: '家庭应用', rss_bytes: 350 * 1048576, count: 2, ok_count: 2 },
      { group: 'AI 服务', rss_bytes: 150 * 1048576, count: 1, ok_count: 1 },
    ],
    top_memory: [
      { id: 'plex', name: 'Plex', rss_bytes: 300 * 1048576 },
      { id: 'llm', name: 'MLX LLM', rss_bytes: 150 * 1048576 },
    ],
  },
  groups: [
    {
      group: '家庭应用',
      rss_bytes: 350 * 1048576,
      ok_count: 2,
      total_count: 2,
      services: [
        {
          id: 'plex', name: 'Plex', state: 'ok', kind: 'script', group: '家庭应用',
          rss_bytes: 300 * 1048576, cpu_pct: 3.1, rss_spark: [290, 295, 300],
        },
        {
          id: 'kids', name: 'Kids', state: 'ok', kind: 'launchd', group: '家庭应用',
          rss_bytes: 50 * 1048576, cpu_pct: 0.2,
        },
      ],
    },
    {
      group: 'AI 服务',
      rss_bytes: 150 * 1048576,
      ok_count: 1,
      total_count: 1,
      services: [
        {
          id: 'llm', name: 'MLX LLM', state: 'ok', kind: 'launchd', group: 'AI 服务',
          rss_bytes: 150 * 1048576, cpu_pct: 1.2,
        },
      ],
    },
  ],
}

beforeEach(() => {
  for (const fn of Object.values(api)) {
    if (typeof fn?.mockReset === 'function') fn.mockResolvedValue({})
  }
})

afterEach(() => {
  vi.clearAllMocks()
})

describe('Services telemetry & sorting', () => {
  it('renders telemetry overview, preserves backend group order, and sorts by RSS numerically', async () => {
    api.getServices.mockResolvedValue(TELEMETRY_STATUS)
    const w = mount(Services, MOUNT)
    await flushPromises()

    expect(w.find('.svc-telemetry-panel').exists()).toBe(true)
    expect(w.findAll('.group-pills .chip').length).toBe(3)
    const spark = w.find('tbody .micro-spark')
    expect(spark.exists()).toBe(true)

    // Backend group order puts '家庭应用' before 'AI 服务' (unlike alphabetical localeCompare)
    const rowsGroup = w.findAll('tbody tr strong').map(el => el.text())
    expect(rowsGroup[0]).toBe('Kids')
    expect(rowsGroup[2]).toBe('MLX LLM')

    // Click RSS sort header -> descending RSS puts Plex (300 MiB) first and sets aria-sort
    const rssBtn = w.findAll('thead button.th-sort').find(b => b.text().includes('services.col_rss'))
    await rssBtn.trigger('click')
    expect(rssBtn.element.closest('th').getAttribute('aria-sort')).toBe('descending')
    const rowsRss = w.findAll('tbody tr strong').map(el => el.text())
    expect(rowsRss).toEqual(['Plex', 'MLX LLM', 'Kids'])

    // Click group pill filters list cleanly
    await w.findAll('.group-pills .chip')[2].trigger('click')
    const rowsFiltered = w.findAll('tbody tr strong').map(el => el.text())
    expect(rowsFiltered).toEqual(['MLX LLM'])
    w.unmount()
  })

  it('MicroSparkline omits SVG below 2 points and handles flat series safely', () => {
    const single = mount(MicroSparkline, { props: { points: [10] } })
    expect(single.find('svg').exists()).toBe(false)
    single.unmount()

    const flat = mount(MicroSparkline, { props: { points: [42, 42, 42] } })
    expect(flat.find('svg').exists()).toBe(true)
    expect(flat.find('svg').attributes('aria-hidden')).toBe('true')
    expect(flat.find('polyline').attributes('points')).toContain(',')
    flat.unmount()
  })

  it('marks custom telemetry and sort buttons with plain-btn so macOS push-button rules do not repaint them', async () => {
    api.getServices.mockResolvedValue(TELEMETRY_STATUS)
    const w = mount(Services, MOUNT)
    await flushPromises()

    for (const sel of ['.svc-stacked-seg', '.svc-legend-item', '.svc-top-item', 'thead button.th-sort']) {
      const nodes = w.findAll(sel)
      expect(nodes.length, `expected ${sel} to render`).toBeGreaterThan(0)
      for (const n of nodes) {
        expect(n.classes(), `${sel} must carry plain-btn`).toContain('plain-btn')
      }
    }
    w.unmount()

    const css = readFileSync(resolve(__dirname, '../styles.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '')
    const macPushRules = css.match(/\[data-theme="macos(?:-dark)?"\] button:not\([^\n]+/g) || []
    expect(macPushRules.length).toBeGreaterThanOrEqual(4)
    for (const line of macPushRules) {
      expect(line).toContain(':not(.plain-btn)')
    }
  })
})
