import { describe, expect, it } from 'vitest'

import en from '../i18n/en.js'
import ja from '../i18n/ja.js'
import zhCN from '../i18n/zh-CN.js'
import { dockerAgeLabel, dockerStatusLabel } from './dockerStatus.js'

const translator = (dict) => (key, params = {}) => {
  const text = key.split('.').reduce((node, part) => node?.[part], dict) ?? key
  return Object.entries(params).reduce((out, [name, value]) => out.replace(`{${name}}`, value), text)
}

// What `docker ps --format {{.Status}}` prints, one row per pattern go-units
// and the daemon can produce.
const SAMPLES = [
  'Up Less than a second',
  'Up 1 second',
  'Up 42 seconds',
  'Up About a minute',
  'Up 5 minutes',
  'Up About an hour',
  'Up 3 hours (healthy)',
  'Up 3 hours (unhealthy)',
  'Up 3 hours (health: starting)',
  'Up 2 days (Paused)',
  'Up 3 weeks',
  'Up 4 months',
  'Up 2 years',
  'Exited (0) 2 days ago',
  'Exited (137) About an hour ago',
  'Restarting (1) 5 seconds ago',
  'Created',
  'Paused',
  'Dead',
  'Removal In Progress',
]

describe('dockerStatusLabel', () => {
  it('reproduces the English Docker text exactly in en', () => {
    const label = dockerStatusLabel(translator(en))
    for (const raw of SAMPLES) expect(label(raw), raw).toBe(raw)
  })

  it('translates every sample in zh-CN and ja, with no key path or placeholder left', () => {
    for (const dict of [zhCN, ja]) {
      const label = dockerStatusLabel(translator(dict))
      for (const raw of SAMPLES) {
        const text = label(raw)
        expect(text, raw).not.toBe(raw)
        expect(text, raw).not.toMatch(/\{\w+\}|docker\.(st|dur)_/)
        expect(text, raw).not.toMatch(/\b(Up|Exited|ago|hours?|days?|minutes?|seconds?)\b/)
      }
    }
    const zh = dockerStatusLabel(translator(zhCN))
    expect(zh('Up 3 hours (healthy)')).toBe('已运行 3 小时 (健康)')
    expect(zh('Exited (0) 2 days ago')).toBe('已退出（0）2 天前')
  })

  it('keeps unknown wording and empty values as they are', () => {
    const label = dockerStatusLabel(translator(zhCN))
    expect(label('Up 3 fortnights')).toBe('Up 3 fortnights')
    expect(label('Something new')).toBe('Something new')
    expect(label('')).toBe('—')
    expect(label(undefined)).toBe('—')
  })
})

describe('dockerAgeLabel', () => {
  const AGES = ['Less than a second ago', 'About a minute ago', '5 minutes ago', 'About an hour ago', '3 weeks ago', '2 years ago']

  it('is the identity in en and translated in zh-CN / ja', () => {
    const label = dockerAgeLabel(translator(en))
    for (const raw of AGES) expect(label(raw), raw).toBe(raw)
    for (const dict of [zhCN, ja]) {
      const tr = dockerAgeLabel(translator(dict))
      for (const raw of AGES) {
        expect(tr(raw), raw).not.toMatch(/ago|[A-Za-z]{3,}|\{\w+\}/)
      }
    }
    expect(dockerAgeLabel(translator(zhCN))('3 weeks ago')).toBe('3 周前')
  })

  it('leaves unknown text alone and keeps an empty value empty', () => {
    const label = dockerAgeLabel(translator(zhCN))
    expect(label('yesterday')).toBe('yesterday')
    expect(label('')).toBe('')
    expect(label(undefined)).toBe('')
  })
})
