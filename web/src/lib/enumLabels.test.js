import { describe, expect, it } from 'vitest'

import en from '../i18n/en.js'
import ja from '../i18n/ja.js'
import zhCN from '../i18n/zh-CN.js'
import { enumLabels } from './enumLabels.js'

const lookup = (dict) => (key) => key.split('.').reduce((node, part) => node?.[part], dict) ?? key

describe('enumLabels', () => {
  it('names every known backend token in all three locales', () => {
    const tokens = {
      alertLevel: ['ok', 'warn', 'down', 'error'],
      alertEvent: ['problem', 'resolved'],
      auditOutcome: ['success', 'failure'],
      ipMode: ['dhcp', 'manual', 'off', 'unknown'],
      ifaceStatus: ['active', 'inactive', 'up', 'down'],
      volumeKind: ['system', 'external', 'orbstack', 'other'],
      brewStatus: ['started', 'stopped', 'none', 'error', 'scheduled', 'unknown'],
    }
    for (const [name, dict] of [['en', en], ['zh-CN', zhCN], ['ja', ja]]) {
      const labels = enumLabels(lookup(dict))
      for (const [table, list] of Object.entries(tokens)) {
        for (const token of list) {
          const text = labels[table](token)
          expect(text, `${name} ${table}.${token}`).not.toMatch(/^[a-z_]+\.[a-z_.]+$/)
          expect(text, `${name} ${table}.${token}`).not.toBe('')
        }
      }
    }
  })

  it('translates for zh-CN and ja instead of echoing the token', () => {
    for (const dict of [zhCN, ja]) {
      const labels = enumLabels(lookup(dict))
      expect(labels.alertEvent('problem')).not.toBe('problem')
      expect(labels.alertEvent('resolved')).not.toBe('resolved')
      expect(labels.auditOutcome('failure')).not.toBe('failure')
      expect(labels.ipMode('manual')).not.toBe('manual')
      expect(labels.ifaceStatus('inactive')).not.toBe('inactive')
      expect(labels.volumeKind('external')).not.toBe('external')
      expect(labels.brewStatus('started')).not.toBe('started')
    }
  })

  it('passes unknown tokens through and keeps the em dash for empty ones', () => {
    const labels = enumLabels(lookup(zhCN))
    expect(labels.alertEvent('pty_start')).toBe('pty_start')
    expect(labels.volumeKind(undefined)).toBe('—')
    expect(labels.volumeKind('')).toBe('—')
    // prototype names are not tokens
    expect(labels.ipMode('constructor')).toBe('constructor')
    expect(labels.ipMode(7)).toBe(7)
  })
})
