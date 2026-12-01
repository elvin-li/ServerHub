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
