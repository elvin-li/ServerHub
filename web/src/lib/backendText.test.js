import { describe, expect, it } from 'vitest'
import { backendText } from './backendText'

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
