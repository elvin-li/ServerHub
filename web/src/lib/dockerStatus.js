import { finiteText } from './finite'

/**
 * `docker ps` prints its Status column in English prose ("Up 3 hours
 * (healthy)", "Exited (0) 2 days ago"). The SPA shows that column, so a zh-CN
 * or ja user read English there. Docker builds the text from a fixed set of
 * patterns (go-units HumanDuration plus the container state), which this maps
 * onto dictionary entries. Anything that does not match is returned verbatim,
 * so a future Docker wording degrades to English instead of a raw key.
 *
 * Keys are spelled out so the i18n coverage test can see them.
 */
const FIXED = [
  [/^Created$/, 'docker.st_created'],
  [/^Paused$/, 'docker.st_paused'],
  [/^Dead$/, 'docker.st_dead'],
  [/^Removal In Progress$/, 'docker.st_removing'],
]

const FLAGS = {
  Paused: 'docker.st_paused',
  healthy: 'docker.st_healthy',
  unhealthy: 'docker.st_unhealthy',
  'health: starting': 'docker.st_health_starting',
}

// [pattern, key, takes {n}]. Order matters only for "1 second" vs "N seconds".
const DURATIONS = [
  [/^Less than a second$/, 'docker.dur_lt_second', false],
  [/^1 second$/, 'docker.dur_second', false],
  [/^(\d+) seconds$/, 'docker.dur_seconds', true],
  [/^About a minute$/, 'docker.dur_minute', false],
  [/^(\d+) minutes$/, 'docker.dur_minutes', true],
  [/^About an hour$/, 'docker.dur_hour', false],
  [/^(\d+) hours$/, 'docker.dur_hours', true],
  [/^(\d+) days$/, 'docker.dur_days', true],
  [/^(\d+) weeks$/, 'docker.dur_weeks', true],
  [/^(\d+) months$/, 'docker.dur_months', true],
  [/^(\d+) years$/, 'docker.dur_years', true],
]

/** @param {(key: string, params?: object) => string} t */
function durationOf(t) {
  return (text) => {
    for (const [pattern, key, takesN] of DURATIONS) {
      const m = pattern.exec(text)
      if (m) return takesN ? t(key, { n: m[1] }) : t(key)
    }
    return null
  }
}

/**
 * `docker images` CreatedSince ("3 weeks ago", "About an hour ago"). Docker
 * wording that does not match is returned unchanged.
 * @param {(key: string, params?: object) => string} t
 */
export function dockerAgeLabel(t) {
  const duration = durationOf(t)
  return (raw) => {
    // Empty stays empty so a template can fall back to CreatedAt with `||`.
    const text = finiteText(raw, '')
    if (typeof text !== 'string') return text
    const m = /^(.+) ago$/.exec(text)
    const d = m ? duration(m[1]) : null
    return d == null ? text : t('docker.ago', { d })
  }
}

/** @param {(key: string, params?: object) => string} t */
export function dockerStatusLabel(t) {
  const duration = durationOf(t)

  return (raw) => {
    const text = finiteText(raw)
    if (typeof text !== 'string') return text
    for (const [pattern, key] of FIXED) if (pattern.test(text)) return t(key)

    let m = /^Up (.+?)(?: \((Paused|healthy|unhealthy|health: starting)\))?$/.exec(text)
    if (m) {
      const d = duration(m[1])
      if (d == null) return text
      const up = t('docker.st_up', { d })
      return m[2] ? `${up} (${t(FLAGS[m[2]])})` : up
    }

    m = /^(Exited|Restarting) \((-?\d+)\) (.+) ago$/.exec(text)
    if (m) {
      const d = duration(m[3])
      if (d == null) return text
      return m[1] === 'Exited'
        ? t('docker.st_exited', { code: m[2], d })
        : t('docker.st_restarting', { code: m[2], d })
    }
    return text
  }
}
