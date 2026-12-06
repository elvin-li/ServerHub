import { describe, expect, it } from 'vitest'
import { barClass, cpuNum, parseList, shortImage } from './formatHelpers'

describe('formatHelpers', () => {
  it('computes usage bar thresholds cleanly', () => {
    expect(barClass(95)).toBe('danger')
    expect(barClass(90)).toBe('danger')
    expect(barClass(75)).toBe('warn')
    expect(barClass(74)).toBe('')
  })

  it('shortens container image references consistently', () => {
    expect(shortImage('')).toBe('')
    expect(shortImage('', { empty: '—' })).toBe('—')
    expect(shortImage('ghcr.io/org/app:latest')).toBe('app:latest')
    const long = 'ghcr.io/org/' + 'a'.repeat(50)
    expect(shortImage(long, { max: 36 }).endsWith('…')).toBe(true)
    expect(shortImage(long, { max: 36 }).length).toBe(35)
  })

  it('parses CPU percentage numbers and comma/space lists', () => {
    expect(cpuNum('12.5%')).toBe(12.5)
    expect(cpuNum(0)).toBe(null)
    expect(cpuNum('n/a')).toBe(null)
    expect(parseList('a, b  c\n d')).toEqual(['a', 'b', 'c', 'd'])
    expect(parseList(null)).toEqual([])
  })
})
