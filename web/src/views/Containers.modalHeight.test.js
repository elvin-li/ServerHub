/**
 * The Containers run dialog used an inline `max-height:90vh`, which beats the
 * stylesheet's `.modal` rule. On a phone that rule is a bottom sheet capped at
 * 92dvh (the visible viewport); `vh` counts the area behind the mobile browser
 * bars, so a tall form ran past what the screen shows. The Shares bottom sheet
 * carries its own cap and gets the same dvh fallback pair as styles.css.
 */
import { describe, expect, it } from 'vitest'
import containers from './Containers.vue?raw'
import shares from './Shares.vue?raw'

describe('dialog height', () => {
  it('Containers dialogs leave max-height to the .modal rule', () => {
    const modals = containers.match(/class="modal"[^>]*/g) || []
    expect(modals.length).toBeGreaterThan(0)
    for (const tag of modals) expect(tag).not.toMatch(/max-height/)
  })

  it('every vh height cap on the Shares sheet is followed by a dvh one', () => {
    const rules = shares.match(/\.share-sheet \{[^}]*\}/g) || []
    expect(rules.length).toBeGreaterThan(0)
    for (const rule of rules) {
      const caps = rule.match(/max-height:\s*[\d.]+d?vh/g) || []
      expect(caps.length).toBeGreaterThan(0)
      expect(caps[caps.length - 1]).toMatch(/dvh$/)
    }
  })
})
