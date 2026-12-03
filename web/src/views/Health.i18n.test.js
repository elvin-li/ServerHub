/**
 * A health row's name / detail / fix come from the backend as English text
 * plus dictionary keys (hub/health_i18n.py). The page shows the key's text in
 * the chosen language, the English text when the key is unknown, and docker's
 * own Status line of the Immich containers through dockerStatus.js.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({ getHealthChecks: vi.fn() }))
vi.mock('../api/client', () => api)

import Health from './Health.vue'
const { setLocale } = await import('../i18n/index.js')

const CHECKS = [
  {
    id: 'disk_root', ok: false, level: 'warn',
    name: 'System disk space', name_key: 'healthchk.disk_root_name',
    detail: 'used 91% (420/460 GB)', detail_key: 'healthchk.disk_root_used',
    fix: 'Clean up large files / Docker images, or expand storage', fix_key: 'healthchk.disk_root_fix_cleanup',
    params: { pct: '91', used: '420', total: '460' },
  },
  {
    id: 'nginx', ok: false, level: 'error',
    name: 'System Nginx gateway', name_key: 'healthchk.nginx_name',
    detail: 'not running', detail_key: 'healthchk.nginx_down',
    fix: 'launchctl kickstart -k gui/$(id -u)/local.system-nginx',
  },
  {
    id: 'future', ok: false, level: 'warn',
    name: 'A check from a newer panel', name_key: 'healthchk.no_such_key',
    detail: 'something odd', detail_key: 'healthchk.no_such_detail',
    fix: '',
  },
  {
    id: 'immich_ct_immich_server', ok: true, level: 'ok',
    name: 'Immich Server container', name_key: 'healthchk.immich_server_name',
    detail: 'Up 3 hours (healthy)', fix: '',
  },
  {
    id: 'workers', ok: false, level: 'error',
    name: 'Panel background workers', name_key: 'healthchk.workers_name',
    detail: 'alerter: thread died; sampler: last tick 120s ago (interval 60s)',
    detail_items: [
      { detail_key: 'healthchk.workers_died', params: { name: 'alerter', age: '0', interval: '0' } },
      { detail_key: 'healthchk.workers_stale', params: { name: 'sampler', age: '120', interval: '60' } },
    ],
    fix: 'Restart the ServerHub panel LaunchAgent (launchctl kickstart)', fix_key: 'healthchk.workers_fix',
    params: { n: '4' },
  },
  { id: 'old', ok: true, level: 'ok', name: 'Row from an old panel', detail: 'fine', fix: '' },
]

async function render(locale) {
  await setLocale('en')
  await setLocale(locale)
  api.getHealthChecks.mockResolvedValue({
    healthy: false, summary: { ok: 2, warn: 2, error: 1, total: 5 }, checks: CHECKS,
  })
  const w = mount(Health, {
    global: { provide: { toast: vi.fn() }, stubs: { SkeletonLoader: true, LoadFailure: true } },
  })
  await flushPromises()
  return w
}

afterEach(async () => {
  vi.clearAllMocks()
  await setLocale('en')
})

describe('Health rows in the panel language', () => {
  it('shows the backend English text word for word in en', async () => {
    const w = await render('en')
    const text = w.text()
    expect(text).toContain('System disk space')
    expect(text).toContain('used 91% (420/460 GB)')
    expect(text).toContain('Clean up large files / Docker images, or expand storage')
    expect(text).toContain('System Nginx gateway')
    expect(text).toContain('Up 3 hours (healthy)')
    expect(text).toContain('alerter: thread died; sampler: last tick 120s ago (interval 60s)')
    w.unmount()
  })

  it.each([
    ['zh-CN', '系统磁盘空间', '已用 91%（420/460 GB）', '系统 Nginx 网关'],
    ['ja', 'システムディスクの空き容量', '使用率 91%（420/460 GB）', 'システム Nginx ゲートウェイ'],
  ])('translates name, detail and fix in %s', async (locale, name, detail, nginx) => {
    const w = await render(locale)
    const text = w.text()
    expect(text).toContain(name)
    expect(text).toContain(detail)
    expect(text).toContain(nginx)
    expect(text).not.toContain('System disk space')
    expect(text).not.toContain('Clean up large files')
    expect(text).not.toContain('used 91%')
    // A shell command stays as the backend wrote it.
    expect(text).toContain('launchctl kickstart -k gui/$(id -u)/local.system-nginx')
    w.unmount()
  })

  it('keeps the English text for a key this build does not know and for old rows', async () => {
    const w = await render('zh-CN')
    const text = w.text()
    expect(text).toContain('A check from a newer panel')
    expect(text).toContain('something odd')
    expect(text).toContain('Row from an old panel')
    expect(text).not.toContain('healthchk.')
    w.unmount()
  })

  it('translates the Status line docker prints on an Immich container row', async () => {
    const w = await render('zh-CN')
    expect(w.text()).not.toContain('Up 3 hours (healthy)')
    expect(w.text()).toContain('3 小时')
    w.unmount()
  })
})

describe('Panel background workers detail', () => {
  it.each([
    ['zh-CN', 'alerter：线程已终止; sampler：上次心跳 120 秒前（间隔 60 秒）'],
    ['ja', 'alerter: スレッドが終了しました; sampler: 最後のティックは 120 秒前（間隔 60 秒）'],
  ])('rebuilds one line per problem in %s', async (locale, line) => {
    const w = await render(locale)
    expect(w.text()).toContain(line)
    expect(w.text()).not.toContain('thread died')
    w.unmount()
  })
})
