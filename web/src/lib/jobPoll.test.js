import { afterEach, describe, expect, it, vi } from 'vitest'

import { createJobPoller, jobPollDelay, tabHidden } from './jobPoll.js'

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

describe('createJobPoller', () => {
  afterEach(() => {
    delete document.hidden
    vi.useRealTimers()
  })

  it('pauses when hidden, resumes on visible, and stops when poll returns false', async () => {
    vi.useFakeTimers()
    let hidden = true
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden })
    let calls = 0
    const poller = createJobPoller({
      intervalMs: 1000,
      poll: async () => {
        calls += 1
        return calls < 2
      },
    })
    await Promise.resolve()
    expect(calls).toBe(0)
    hidden = false
    document.dispatchEvent(new Event('visibilitychange'))
    await Promise.resolve()
    expect(calls).toBe(1)
    await vi.advanceTimersByTimeAsync(1000)
    expect(calls).toBe(2)
    await vi.advanceTimersByTimeAsync(5000)
    expect(calls).toBe(2)
    poller.stop()
  })

  it('invokes onError once per failure and stops cleanly on stop()', async () => {
    vi.useFakeTimers()
    const errs = []
    const poller = createJobPoller({
      intervalMs: 1000,
      poll: async () => { throw new Error('boom') },
      onError: (e, n) => errs.push([e.message, n]),
    })
    await Promise.resolve()
    expect(errs).toEqual([['boom', 1]])
    poller.stop()
    await vi.advanceTimersByTimeAsync(5000)
    expect(errs).toEqual([['boom', 1]])
  })
})
