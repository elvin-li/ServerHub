/**
 * User-facing words in a template go through t().
 *
 * The CJK ratchet in i18n/i18n.test.js only sees Chinese literals. An English
 * literal ("Backend", "Interval", "Lookup") is invisible to it, and reads as an
 * untranslated hole in the zh-CN and ja UI. This scans every template's text
 * nodes for bare Latin words and fails on any that is not a technical token on
 * the allowlist below (a protocol, a file, a launchd key, a product name: the
 * things a Chinese admin also sees in English).
 *
 * Add to ALLOWED only a token that is the same in every language. A word that
 * has a translation belongs in the dictionaries.
 */
import { readFileSync, readdirSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = resolve(__dirname, '..')

function vueFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = join(dir, e.name)
    if (e.isDirectory()) return vueFiles(full)
    return e.name.endsWith('.vue') ? [full] : []
  })
}

const ALLOWED = new Set([
  'STARTTLS', 'SSL/TLS', 'URL', 'plist', 'Compose', 'launchctl', 'RunAtLoad', 'KeepAlive',
  'StartInterval', 'StartCalendarInterval', 'networksetup', 'docker', 'orb', 'OrbStack', 'CPU',
  'CPU%', 'MEM%', 'RSS', 'PID', 'TIME', 'UID', 'MTU', 'MAC', 'IPv4', 'IPv6', 'IP', 'ID', 'DNS',
  'Flags', 'Python', 'GitHub', 'Homebrew', 'macOS', 'Ping', 'UTM', 'NTP', 'Unix', 'WoL', 'SMART',
  'PSK', 'SSD', 'Docker', 'Immich', 'ServerHub', 'smbd', 'disksleep', 'LocalHostName',
  'Nginx HTTPS', 'Apple container', 'Cgroup', 'docker CLI', 'orb CLI', 'server_name',
  '/bin/sh', '/bin/bash', '/bin/ash', 'docker system df', 'OS / Arch', 'CPU / RAM',
  'docker / orb', 'admin / wheel / root', 'Env', 'pause', 'unless-stopped', 'always',
  'on-failure', 'path', 'compose', 'package', 'backend', 'uuid', 'launchd',
  'brew install wireguard-tools wireguard-go', 'services.yaml → maintenance:', 'Unraid', 'GPU', 'alias-ip/32',
])

function textNodes(template) {
  const body = template.replace(/<!--[\s\S]*?-->/g, '')
  const out = []
  for (const m of body.matchAll(/>([^<>{}]*[A-Za-z]{3,}[^<>{}]*)</g)) {
    const text = m[1].replace(/&lt;|&gt;|&amp;/g, '').trim()
    if (text && /[A-Za-z]{3,}/.test(text)) {
      out.push({ text, line: body.slice(0, m.index).split('\n').length })
    }
  }
  return out
}

describe('templates carry no untranslated English words', () => {
  it('every Latin text node is a technical token or goes through t()', () => {
    const offenders = []
    for (const file of vueFiles(SRC)) {
      const src = readFileSync(file, 'utf8')
      const template = src.split(/<script\b/)[0]
      for (const { text, line } of textNodes(template)) {
        if (!ALLOWED.has(text)) offenders.push(`${relative(SRC, file)}:${line} ${JSON.stringify(text)}`)
      }
    }
    expect(offenders, `move these into the dictionaries:\n  ${offenders.join('\n  ')}`).toEqual([])
  })
})
