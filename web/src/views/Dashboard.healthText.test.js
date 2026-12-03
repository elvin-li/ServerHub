/**
 * The Dashboard's failed-checks list shows each row's name and detail in the
 * panel language when the row carries dictionary keys (hub/health_i18n.py), and
 * the English text otherwise.
 */
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { applyAuthStatus } from '../lib/authState'
import en from '../i18n/en.js'
import zhCN from '../i18n/zh-CN.js'

const locale = vi.hoisted(() => ({
  t: (key) => key,
}))
const themeId = vi.hoisted(() => ({ value: 'macos' }))

vi.mock('../api/client', () => ({
  doAction: vi.fn(),
  getAlerts: vi.fn(async () => ({ alerts: [] })),
  getBookmarks: vi.fn(async () => ({ bookmarks: [] })),
  getContainers: vi.fn(async () => ({ containers: [], stats: {} })),
  getHealthChecks: vi.fn(async () => ({ summary: { ok: 0, warn: 0, error: 0 }, checks: [] })),
  getHost: vi.fn(async () => ({ hostname: 'test-host', ncpu: 8 })),
  getListeningPorts: vi.fn(async () => ({ ports: [] })),
  getMetricsRange: vi.fn(async () => ({ points: [], tier: 'raw', since: 0, until: 1 })),
  getPower: vi.fn(async () => ({})),
  getSensors: vi.fn(async () => ({ cpu: {}, memory: {}, network: {} })),
  getStatus: vi.fn(async () => ({ groups: [] })),
  getStorage: vi.fn(async () => ({ volumes: [], disks: [] })),
  getUps: vi.fn(async () => ({ present: false })),
  getOllamaStatus: vi.fn(async () => ({ installed: false, reachable: false })),
  powerAction: vi.fn(),
  setSystemSharing: vi.fn(),
}))
vi.mock('../lib/poll', () => ({ startVisibleInterval: () => () => {} }))
vi.mock('../theme', () => ({
  injectTheme: () => ({
    theme: themeId,
    resolveThemeId: (id) => id,
    themes: [],
    setTheme: vi.fn(),
  }),
}))
vi.mock('../i18n', () => ({
  injectI18n: () => ({
    t: (key, params = {}) => locale.t(key, params),
    errText: (v) => String(v),
  }),
}))

const { getHealthChecks } = await import('../api/client')
const Dashboard = (await import('./Dashboard.vue')).default


const DICTS = { en, 'zh-CN': zhCN }

async function render(dict) {
  locale.t = (key, params = {}) => {
    const text = key.split('.').reduce((o, k) => (o == null ? o : o[k]), dict)
    return Object.entries(params).reduce(
      (out, [name, value]) => out.replace(`{${name}}`, value),
      String(text ?? key),
    )
  }
  getHealthChecks.mockResolvedValue({
    healthy: false,
    summary: { ok: 0, warn: 2, error: 1, total: 3 },
    checks: [
      {
        id: 'disk_root', ok: false, level: 'warn',
        name: 'System disk space', name_key: 'healthchk.disk_root_name',
        detail: 'used 91% (420/460 GB)', detail_key: 'healthchk.disk_root_used',
        params: { pct: '91', used: '420', total: '460' },
      },
      { id: 'old', ok: false, level: 'warn', name: 'Row from an older panel', detail: 'still English' },
      {
        id: 'immich_ct_immich_server', ok: false, level: 'error',
        name: 'Immich Server container', name_key: 'healthchk.immich_server_name',
        detail: 'Exited (0) 5 minutes ago',
      },
    ],
  })
  const wrapper = mount(Dashboard, {
    global: {
      provide: { toast: () => {} },
      stubs: { RouterLink: { template: '<a class="router-link-stub"><slot /></a>', props: ['to'] } },
    },
  })
  await flushPromises()
  await flushPromises()
  return wrapper
}

beforeEach(() => {
  localStorage.clear()
  applyAuthStatus({ authenticated: false })
})

afterEach(() => {
  applyAuthStatus({ authenticated: false })
  vi.clearAllMocks()
})

describe('Dashboard failed checks', () => {
  it('reads the English text word for word in en', async () => {
    const w = await render(DICTS.en)
    const text = w.find('.failed-checks').text()
    expect(text).toContain('System disk space')
    expect(text).toContain('used 91% (420/460 GB)')
    expect(text).toContain('Immich Server container')
    expect(text).toContain('Exited (0) 5 minutes ago')
    w.unmount()
  })

  it('shows keyed rows in zh-CN and leaves a row without keys in English', async () => {
    const w = await render(DICTS['zh-CN'])
    const text = w.find('.failed-checks').text()
    expect(text).toContain('系统磁盘空间')
    expect(text).toContain('已用 91%（420/460 GB）')
    expect(text).toContain('Immich Server 容器')
    expect(text).not.toContain('System disk space')
    expect(text).toContain('Row from an older panel')
    expect(text).toContain('still English')
    // docker's own Status line goes through the docker wording table
    expect(text).not.toContain('Exited (0) 5 minutes ago')
    w.unmount()
  })
})
