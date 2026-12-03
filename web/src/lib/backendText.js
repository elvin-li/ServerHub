import { asRecord, recGet } from './finite'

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
