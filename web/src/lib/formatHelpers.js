import { asTrimmed, finiteText } from './finite'

/** CSS threshold class for usage bars (>= 90 danger, >= 75 warn). */
export function barClass(pct) {
  if (pct >= 90) return 'danger'
  if (pct >= 75) return 'warn'
  return ''
}

/** Compact image label showing the leaf segment truncated to *max* characters. */
export function shortImage(img, { max = 36, empty = '' } = {}) {
  const s = String(finiteText(img, ''))
  if (!s) return empty
  const leaf = s.split('/').pop()
  return leaf.length > max ? leaf.slice(0, max - 2) + '…' : leaf
}

/** Parse a percentage string or number into a finite number, or null. */
export function cpuNum(s) {
  if (!s) return null
  const n = parseFloat(String(s).replace('%', ''))
  return Number.isFinite(n) ? n : null
}

/** Split whitespace/comma-separated form input into trimmed non-empty tokens. */
export function parseList(raw) {
  return asTrimmed(raw)
    .split(/[\s,]+/)
    .map((s) => asTrimmed(s))
    .filter(Boolean)
}
