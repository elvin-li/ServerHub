import { dockerStatusLabel } from './dockerStatus'
import { asRecord, finiteText, recGet } from './finite'

/**
 * Text the backend ships as English plus a dictionary key
 * (`name` / `name_key`, `detail` / `detail_key`, `message` / `message_key`,
 * and one shared `params` object). The key wins when the dictionary has it;
 * otherwise the English text the backend sent is shown, so a row from an
 * older panel, or a key this build does not know, still reads fine.
 *
 * `t` returns the key itself for a missing entry, which is how a miss is told
 * apart from a hit.
 *
 * @param {(key: string, params?: object) => string} t
 * @param {(value: unknown) => unknown} [errText] translates a bare error code
 */
export function backendText(t, errText = (v) => v) {
  return (row, field) => {
    const key = recGet(row, `${field}_key`)
    if (typeof key === 'string' && key) {
      const text = t(key, asRecord(recGet(row, 'params')))
      if (text !== key) return text
    }
    return errText(recGet(row, field))
  }
}

/**
 * Same for a health row (Health page, Dashboard's failed checks). The detail
 * of an Immich container row is docker's own Status line, which has no key
 * (it is not our wording) and goes through dockerStatus.js instead.
 *
 * @param {(key: string, params?: object) => string} t
 * @param {(value: unknown) => unknown} [errText]
 */
export function healthRowText(t, errText = (v) => v) {
  const text = backendText(t, errText)
  const docker = dockerStatusLabel(t)
  return (row, field) => {
    const out = text(row, field)
    if (field === 'detail' && !recGet(row, 'detail_key')) {
      if (String(recGet(row, 'id')).startsWith('immich_ct_')) return docker(out)
      const joined = itemsText(t, row)
      if (joined !== null) return joined
    }
    return out
  }
}

/**
 * A detail made of several problems ("Panel background workers": one line per
 * dead or stale thread) arrives as `detail_items`, each `{detail_key, params}`.
 * The English detail is those lines joined with "; " and cut at 160 characters;
 * this rebuilds it the same way in the page language. Returns null (show the
 * English detail) when there are no items or one of the keys is unknown.
 */
function itemsText(t, row) {
  const items = recGet(row, 'detail_items')
  if (!Array.isArray(items) || !items.length) return null
  const parts = []
  for (const item of items) {
    const key = recGet(item, 'detail_key')
    if (typeof key !== 'string' || !key) return null
    const part = t(key, asRecord(recGet(item, 'params')))
    if (part === key) return null
    parts.push(part)
  }
  return parts.join('; ').slice(0, 160)
}

/** Translate a soft-failure JSON payload via ``err.<code>``, ``message_key``, ``message``, or *fallbackKey*. */
export function softErrorText(t, raw, fallbackKey = 'common.fail') {
  const rec = asRecord(raw)
  const code = recGet(rec, 'code')
  if (code) {
    const key = `err.${code}`
    const translated = t(key, asRecord(recGet(rec, 'params')))
    if (translated !== key) return translated
  }
  const msg = backendText(t)(rec, 'message')
  return finiteText(msg, '') || t(fallbackKey)
}
