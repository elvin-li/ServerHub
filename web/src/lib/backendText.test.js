import { describe, expect, it } from 'vitest'
import { backendText, healthRowText, softErrorText } from './backendText'

const DICT = {
  'healthchk.disk_root_used': 'used {pct}% ({used}/{total} GB)',
  'healthchk.nginx_down': 'not running',
}
const t = (key, params) => {
  const raw = DICT[key]
  if (raw == null) return key
  return raw.replace(/\{(\w+)\}/g, (_, k) => (params?.[k] == null ? `{${k}}` : String(params[k])))
}

describe('backendText', () => {
  const text = backendText(t)

  it('prefers the dictionary entry and fills the shared params', () => {
    const row = {
      detail: 'used 41% (190/460 GB)',
      detail_key: 'healthchk.disk_root_used',
      params: { pct: '41', used: '190', total: '460' },
    }
    expect(text(row, 'detail')).toBe('used 41% (190/460 GB)')
  })

  it('falls back to the English text when the key is not in the dictionary', () => {
    const row = { name: 'System disk space', name_key: 'healthchk.not_there' }
    expect(text(row, 'name')).toBe('System disk space')
  })

  it('falls back to the English text for a row from a panel that sends no keys', () => {
    expect(text({ fix: 'Check the disk' }, 'fix')).toBe('Check the disk')
    expect(text({}, 'fix')).toBeUndefined()
  })

  it('ignores a key that is not a non-empty string', () => {
    expect(text({ detail: 'x', detail_key: 7 }, 'detail')).toBe('x')
    expect(text({ detail: 'x', detail_key: '' }, 'detail')).toBe('x')
  })

  it('passes the English text through errText so a bare error code still translates', () => {
    const withErr = backendText(t, (v) => (v === 'immich.worker_down' ? 'down!' : v))
    expect(withErr({ detail: 'immich.worker_down' }, 'detail')).toBe('down!')
    expect(withErr({ detail: 'not running', detail_key: 'healthchk.nginx_down' }, 'detail')).toBe('not running')
  })

  it('survives a non-object row', () => {
    expect(text(null, 'name')).toBeUndefined()
    expect(text('row', 'name')).toBeUndefined()
  })
})

describe('healthRowText', () => {
  const dict = { 'docker.st_up': 'Up {d}', 'docker.dur_hours': '{n} hours' }
  const tt = (key, params) => {
    const raw = dict[key]
    if (raw == null) return key
    return raw.replace(/\{(\w+)\}/g, (_, k) => (params?.[k] == null ? `{${k}}` : String(params[k])))
  }
  const text = healthRowText(tt)

  it('passes docker\'s Status line of an Immich container row through dockerStatus', () => {
    const row = { id: 'immich_ct_immich_server', detail: 'Up 3 hours' }
    expect(text(row, 'detail')).toBe('Up 3 hours')
    const zh = healthRowText((k, p) => ({ 'docker.st_up': '已运行 {d}', 'docker.dur_hours': '{n} 小时' }[k] ?? k)
      .replace('{d}', p?.d).replace('{n}', p?.n))
    expect(zh(row, 'detail')).toBe('已运行 3 小时')
  })

  it('leaves other rows and keyed details alone', () => {
    expect(text({ id: 'brew_grafana', detail: 'Up 3 hours' }, 'detail')).toBe('Up 3 hours')
    expect(text({ id: 'immich_ct_x', detail: 'container not found', detail_key: 'healthchk.immich_ct_missing' }, 'detail'))
      .toBe('container not found')
  })
})

describe('healthRowText detail_items', () => {
  const dict = {
    'healthchk.workers_died': '{name}: thread died',
    'healthchk.workers_stale': '{name}: last tick {age}s ago (interval {interval}s)',
  }
  const tt = (key, params) => {
    const raw = dict[key]
    if (raw == null) return key
    return raw.replace(/\{(\w+)\}/g, (_, k) => (params?.[k] == null ? `{${k}}` : String(params[k])))
  }
  const text = healthRowText(tt)
  const ROW = {
    id: 'workers',
    detail: 'alerter: thread died; sampler: last tick 120s ago (interval 60s)',
    detail_items: [
      { detail_key: 'healthchk.workers_died', params: { name: 'alerter', age: '0', interval: '0' } },
      { detail_key: 'healthchk.workers_stale', params: { name: 'sampler', age: '120', interval: '60' } },
    ],
  }

  it('rebuilds the joined English detail word for word', () => {
    expect(text(ROW, 'detail')).toBe(ROW.detail)
  })

  it('cuts the line at 160 characters like the backend', () => {
    const items = Array.from({ length: 8 }, (_, i) => ({
      detail_key: 'healthchk.workers_died', params: { name: `worker-number-${i}` },
    }))
    const out = text({ id: 'workers', detail: 'x', detail_items: items }, 'detail')
    expect(out.length).toBe(160)
    expect(out.startsWith('worker-number-0: thread died; worker-number-1')).toBe(true)
  })

  it('shows the English detail when an item key is unknown, the list is empty or the shape is wrong', () => {
    const unknown = { ...ROW, detail_items: [{ detail_key: 'healthchk.nope', params: {} }] }
    expect(text(unknown, 'detail')).toBe(ROW.detail)
    expect(text({ ...ROW, detail_items: [] }, 'detail')).toBe(ROW.detail)
    expect(text({ ...ROW, detail_items: 'x' }, 'detail')).toBe(ROW.detail)
    expect(text({ ...ROW, detail_items: [{ params: {} }] }, 'detail')).toBe(ROW.detail)
  })

  it('leaves a row with its own detail_key alone', () => {
    const keyed = { ...ROW, detail_key: 'healthchk.workers_died', params: { name: 'a' } }
    expect(text(keyed, 'detail')).toBe('a: thread died')
  })
})

describe('softErrorText', () => {
  const dict = {
    'err.auth.bad': 'Bad auth: {n}',
    'bemsg.ping_fail': 'Ping failed ({host})',
    'common.fail': 'Failed',
  }
  const tt = (key, params) => {
    const raw = dict[key]
    if (raw == null) return key
    return raw.replace(/\{(\w+)\}/g, (_, k) => (params?.[k] == null ? `{${k}}` : String(params[k])))
  }

  it('prefers translated error code, then message_key, then message, then fallbackKey', () => {
    expect(softErrorText(tt, { code: 'auth.bad', params: { n: 2 }, message: 'raw' })).toBe('Bad auth: 2')
    expect(softErrorText(tt, { message_key: 'bemsg.ping_fail', params: { host: '1.1.1.1' }, message: 'raw' })).toBe('Ping failed (1.1.1.1)')
    expect(softErrorText(tt, { message: 'raw err' })).toBe('raw err')
    expect(softErrorText(tt, {})).toBe('Failed')
  })
})

