/**
 * Delay helpers for the hand-rolled "tail a job log" loops (Compose, Containers,
 * Apps, Tools, Maintenance, Ollama pull).  They chain setTimeout after each
 * response, so they never overlap; these helpers add what lib/poll.js gives the
 * fixed-interval pollers: back-off while the host keeps failing, and no
 * requests from a hidden tab.
 */

/** Delay before the next tick: base × 1.5^failures, capped at 6 × base. */
export function jobPollDelay(baseMs, failures) {
  const n = Number.isFinite(failures) && failures > 0 ? failures : 0
  return Math.min(baseMs * Math.pow(1.5, n), baseMs * 6)
}

/** True while the tab is in the background. */
export function tabHidden() {
  return typeof document !== 'undefined' && document.hidden === true
}

/**
 * Sequential job-log poller with exponential backoff and visibility pausing.
 * Returning `false` from `poll()` stops polling automatically.
 */
export function createJobPoller({ intervalMs = 1500, poll, onError, immediate = true } = {}) {
  let timer = null
  let pausedForHidden = false
  let stopped = false
  let failures = 0
  let inflight = false
  let generation = 0

  const clearTimer = () => {
    if (timer != null) {
      clearTimeout(timer)
      timer = null
    }
  }

  const schedule = (delay) => {
    if (stopped) return
    clearTimer()
    const gen = generation
    timer = setTimeout(() => {
      timer = null
      if (!stopped && gen === generation) void step()
    }, delay)
  }

  const stop = () => {
    if (stopped) return
    stopped = true
    generation += 1
    pausedForHidden = false
    clearTimer()
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }

  const step = async () => {
    if (stopped || inflight) return
    if (tabHidden()) {
      pausedForHidden = true
      schedule(intervalMs)
      return
    }
    pausedForHidden = false
    inflight = true
    const gen = generation
    let keepGoing = true
    try {
      keepGoing = (await poll(failures)) !== false
      if (stopped || gen !== generation) return
      failures = 0
    } catch (err) {
      if (stopped || gen !== generation) return
      failures += 1
      if (typeof onError === 'function') onError(err, failures)
      keepGoing = true
    } finally {
      inflight = false
    }
    if (stopped || gen !== generation) return
    if (!keepGoing) {
      stop()
      return
    }
    schedule(jobPollDelay(intervalMs, failures))
  }

  const onVisibility = () => {
    if (stopped) return
    if (tabHidden()) {
      pausedForHidden = true
      clearTimer()
    } else if (pausedForHidden) {
      pausedForHidden = false
      void step()
    }
  }

  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onVisibility)
  }
  if (immediate) void step()
  else schedule(intervalMs)

  return { stop }
}
