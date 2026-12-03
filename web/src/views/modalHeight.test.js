/**
 * The Backups and Scheduler dialogs used an inline `max-height:90vh`, which
 * beats the stylesheet's `.modal` rule. On a phone that rule is a bottom
 * sheet capped at 92dvh (the visible viewport); `vh` there counts the area
 * behind the mobile browser bars, so a tall form could run past what the
 * screen shows. The base rule also already scrolls (overflow-y: auto).
 */
import { describe, expect, it } from 'vitest'
import backups from './Backups.vue?raw'
import scheduler from './Scheduler.vue?raw'

describe('dialog height', () => {
  it.each([['Backups', backups], ['Scheduler', scheduler]])('%s dialogs leave max-height to the .modal rule', (_name, src) => {
    const modals = src.match(/class="modal"[^>]*/g) || []
    expect(modals.length).toBeGreaterThan(0)
    for (const tag of modals) expect(tag).not.toMatch(/max-height/)
  })
})
