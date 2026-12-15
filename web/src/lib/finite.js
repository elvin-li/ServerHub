/**
 * Reject non-finite values (Infinity/NaN) and coerce malformed payloads safely.
 */

/** Coerce a response payload to an array or plain record. */
export function asJsonBody(value) {
  return Array.isArray(value) ? value : asRecord(value)
}

/** Return *value* when it is an array, otherwise []. */
export function asArray(value) {
  return Array.isArray(value) ? value : []
}

/** Return *value* when it is a plain non-array object, otherwise {}. */
export function asRecord(value) {
  return value != null && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

/** Return trimmed *value* when it is a string, otherwise ''. */
export function asTrimmed(value) {
  return typeof value === 'string' ? value.trim() : ''
}

/** Encode *value* for URI segments when it is a string or finite number. */
export function asUri(value) {
  try {
    if (typeof value === 'number' && Number.isFinite(value)) return encodeURIComponent(String(value))
    if (typeof value === 'string') return encodeURIComponent(value)
    return ''
  } catch {
    return ''
  }
}

/** Safely read *key* from a record, guarding throwing getters and proxies. */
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

/** Serialize *value* with JSON.stringify, returning '' on circular or bigint errors. */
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

/** Parse JSON *text*, returning *fallback* on invalid input. */
export function jsonLoad(text, fallback = null) {
  try {
    return JSON.parse(text)
  } catch {
    return fallback
  }
}
const localDateFormatter = typeof Intl !== 'undefined' && typeof Intl.DateTimeFormat === 'function'
  ? new Intl.DateTimeFormat(undefined, {
      year: 'numeric',
      month: 'numeric',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
      second: '2-digit',
    })
  : null

/** Format a valid Date using the shared local date-time formatter. */
export function fmtLocalDate(d) {
  if (!(d instanceof Date) || Number.isNaN(d.getTime())) return ''
  return localDateFormatter ? localDateFormatter.format(d) : d.toLocaleString()
}

export function fmtTs(value, fallback = '—') {
  const n = finiteN(value, null)
  if (n == null || n <= 0) return fallback
  return fmtLocalDate(new Date(n * 1000)) || fallback
}
