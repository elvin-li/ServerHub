/**
 * Reject leftover Infinity/NaN so templates cannot print those words.
 *
 * JSON leftover numbers survive as JS Infinity/NaN; interpolating them
 * verbatim is how the session toolbar, log sizes and bookmark latency
 * used to render "Infinity".
 */

/** Hostile leftover JSON bodies used to be primitives; field reads then threw. */
export function asJsonBody(value) {
  return Array.isArray(value) ? value : asRecord(value)
}

/** Hostile leftover lists used to be mappings; `.filter`/`.map` then threw. */
export function asArray(value) {
  return Array.isArray(value) ? value : []
}

/** Hostile leftover mappings used to be lists; Object.values/v-for then threw. */
export function asRecord(value) {
  return value != null && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

/** Hostile leftover needles used to throw on `.trim()`. */
export function asTrimmed(value) {
  return typeof value === 'string' ? value.trim() : ''
}

/** Hostile leftover ids used to throw in encodeURIComponent. */
export function asUri(value) {
  try {
    if (typeof value === 'number' && Number.isFinite(value)) return encodeURIComponent(String(value))
    if (typeof value === 'string') return encodeURIComponent(value)
    return ''
  } catch {
    return ''
  }
}

/** Hostile leftover field reads used to throw on getter bombs. */
export function recGet(value, key, fallback = undefined) {
  try {
    const rec = asRecord(value)
    return rec[key]
  } catch {
    return fallback
  }
}

export function finiteN(value, fallback = '—') {
  if (value == null || value === '') return fallback
  const n = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(n) ? n : fallback
}

export function finiteText(value, fallback = '—') {
  if (value == null || value === '') return fallback
  if (typeof value === 'number' && !Number.isFinite(value)) return fallback
  if (value === 'Infinity' || value === '-Infinity' || value === 'NaN') return fallback
  return value
}

// Schemes that run script or read local data when an <a> or window.open
// follows them.  The CSP already refuses javascript: navigations; this is the
// second wall for link fields that come from container labels, catalog
// templates and VM metadata.
const UNSAFE_HREF_SCHEME = /^(?:javascript|data|vbscript|file|blob):/i

/** Server-supplied link text for :href / window.open, '' when unsafe. */
export function hrefText(value) {
  const text = finiteText(value, '')
  if (typeof text !== 'string' || !text) return ''
  // The URL parser drops tab/CR/LF anywhere and leading C0/space, so
  // ``java\tscript:`` and `` javascript:`` are still javascript:.
  const probe = text.replace(/[\t\n\r]/g, '').replace(/^[\u0000-\u0020]+/, '')
  return UNSAFE_HREF_SCHEME.test(probe) ? '' : text
}

export function fmtGb(value, fallback = '—') {
  const n = finiteN(value, null)
  return n == null ? fallback : `${n} GB`
}

export function fmtMb(value, fallback = '—') {
  const n = finiteN(value, null)
  return n == null ? fallback : `${n} MB`
}

export function withUnit(value, unit, fallback = '—') {
  const n = finiteN(value, null)
  return n == null ? fallback : `${n}${unit}`
}

export function barPct(value) {
  const n = Number(value)
  return Number.isFinite(n) ? Math.max(0, Math.min(100, n)) : 0
}

/** Leftover circular/bigint mappings used to throw out of JSON.stringify. */
export function jsonDump(value, space) {
  try {
    const text = JSON.stringify(value, null, space)
    return text == null ? '' : text
  } catch {
    return ''
  }
}

export function jsonText(value, fallback = '—', space) {
  const text = jsonDump(value, space)
  return text === '' ? fallback : text
}

/** Leftover invalid JSON used to throw out of JSON.parse. */
export function jsonLoad(text, fallback = null) {
  try {
    return JSON.parse(text)
  } catch {
    return fallback
  }
}
export function fmtTs(value, fallback = '—') {
  const n = finiteN(value, null)
  if (n == null || n <= 0) return fallback
  const d = new Date(n * 1000)
  return Number.isNaN(d.getTime()) ? fallback : d.toLocaleString()
}
