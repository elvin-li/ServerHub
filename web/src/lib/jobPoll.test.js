import { afterEach, describe, expect, it } from 'vitest'

import { jobPollDelay, tabHidden } from './jobPoll.js'

describe('jobPollDelay', () => {
  it('is the base delay with no failures', () => {
    expect(jobPollDelay(1500, 0)).toBe(1500)
  })
  it('grows 1.5x per failure and caps at 6x', () => {
    expect(jobPollDelay(1000, 1)).toBe(1500)
    expect(jobPollDelay(1000, 2)).toBe(2250)
    expect(jobPollDelay(1000, 4)).toBeCloseTo(5062.5)
    expect(jobPollDelay(1000, 5)).toBe(6000)
    expect(jobPollDelay(1000, 50)).toBe(6000)
  })
  it('treats junk failure counts as zero', () => {
    expect(jobPollDelay(1000, -3)).toBe(1000)
    expect(jobPollDelay(1000, NaN)).toBe(1000)
    expect(jobPollDelay(1000, undefined)).toBe(1000)
  })
})

describe('tabHidden', () => {
  afterEach(() => { delete document.hidden })
  it('follows document.hidden', () => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true })
    expect(tabHidden()).toBe(true)
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => false })
    expect(tabHidden()).toBe(false)
  })
})
