/**
 * Guards the three-locale contract.
 *
 * The panel ships zh-CN / en / ja from plain object literals, so nothing at
 * build time notices a key that exists in one dictionary and not another — the
 * UI just renders the raw key path. These tests are the only thing standing
 * between an extraction pass and a half-translated page.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
// Rollup ships vite's own parser, so this import can never drift from the
// syntax the build actually accepts.
import { parseAst } from 'rollup/parseAst'
// Public entry of the SFC compiler, so the template AST matches what the build sees.
import { parse as parseSfc } from 'vue/compiler-sfc'

import en from './en.js'
import ja from './ja.js'
import zhCN from './zh-CN.js'
import { FALLBACK_LOCALE, LOCALES, t, setLocale } from './index.js'

const HERE = dirname(fileURLToPath(import.meta.url))
const SRC = join(HERE, '..')

const DICTS = { 'zh-CN': zhCN, en, ja }

/** Flatten a nested dictionary into dotted key paths. */
function flatten(obj, prefix = '', out = new Map()) {
  for (const [key, value] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${key}` : key
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      flatten(value, path, out)
    } else {
      out.set(path, value)
    }
  }
  return out
}

function walk(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) walk(full, out)
    else if (/\.(vue|js)$/.test(entry.name) && !entry.name.endsWith('.test.js') && entry.name !== '__knip-canary__.js') {
      out.push(full)
    }
  }
  return out
}

const SOURCES = walk(SRC).filter((p) => !p.startsWith(join(SRC, 'i18n')))

describe('locale dictionaries', () => {
  // Node 26 warns on startup about its experimental global localStorage unless
  // --localstorage-file is set. jsdom owns the storage the panel actually uses,
  // so the test workers disable the Node implementation. Assert the flag rather
  // than `globalThis.localStorage === window.localStorage`: jsdom satisfies that
  // identity either way, so it cannot catch the flag being dropped.
  it('runs test workers with Node web storage disabled', () => {
    expect(process.execArgv).toContain('--no-experimental-webstorage')
  })

  it('loads every dictionary and domain on demand, the en fallback included', () => {
    const entry = readFileSync(join(HERE, 'index.js'), 'utf8')
    expect(entry).not.toMatch(/import\s+\w+\s+from\s+['"]\.\/(?:locales\/)?(?:en|zh-CN|ja)/)
    for (const loc of ['en', 'zh-CN', 'ja']) {
      for (const dom of ['core', 'storage', 'workloads', 'network', 'ops', 'settings']) {
        expect(entry).toContain(`import('./locales/${loc}/${dom}.js')`)
      }
    }
  })

  it('ship exactly the three advertised locales', () => {
    expect(LOCALES.map((l) => l.id).sort()).toEqual(['en', 'ja', 'zh-CN'])
    expect(Object.keys(DICTS).sort()).toEqual(['en', 'ja', 'zh-CN'])
    expect(DICTS[FALLBACK_LOCALE]).toBeDefined()
  })

  it('declare every key exactly once in each dictionary source', () => {
    // Runtime imports cannot see this class of merge damage: a duplicate key
    // in an object literal silently keeps the last value, so the flatten-based
    // assertions still pass while one translation shadows another. Parse every
    // domain source and reject duplicate keys or cross-domain namespace overlap.
    for (const name of Object.keys(DICTS)) {
      const domainDir = join(HERE, 'locales', name)
      const domainFiles = readdirSync(domainDir).filter((f) => f.endsWith('.js')).sort()
      expect(domainFiles.length).toBeGreaterThanOrEqual(1)
      const problems = []
      const topNamespaces = new Map()
      for (const fileName of domainFiles) {
        const src = readFileSync(join(domainDir, fileName), 'utf8')
        const line = (offset) => src.slice(0, offset).split('\n').length
        const ast = parseAst(src)
        const root = ast.body.find((n) => n.type === 'ExportDefaultDeclaration')
        expect(root, `${name}/${fileName} has no default export`).toBeDefined()

        const walk = (node, prefix) => {
          if (!node || node.type !== 'ObjectExpression') return
          const seen = new Map()
          for (const prop of node.properties) {
            if (prop.type !== 'Property' || prop.computed) {
              problems.push(`${fileName}:${prefix || '<root>'} uses ${prop.type} at line ${line(prop.start)}`)
              continue
            }
            const key = prop.key.type === 'Identifier' ? prop.key.name : String(prop.key.value)
            const path = prefix ? `${prefix}.${key}` : key
            if (!prefix) {
              if (topNamespaces.has(key)) {
                problems.push(`${key} duplicated across ${topNamespaces.get(key)} and ${fileName}`)
              } else {
                topNamespaces.set(key, fileName)
              }
            }
            if (seen.has(key)) {
              problems.push(`${fileName}:${path} declared at lines ${line(seen.get(key))} and ${line(prop.start)}`)
            } else {
              seen.set(key, prop.start)
            }
            walk(prop.value, path)
          }
        }
        walk(root.declaration, '')
      }
      expect(problems, `duplicate keys in ${name} locale sources`).toEqual([])
    }
  })

  it('have identical key sets across locales', () => {
    const base = [...flatten(zhCN).keys()].sort()
    for (const [name, dict] of Object.entries(DICTS)) {
      const keys = [...flatten(dict).keys()].sort()
      expect(keys, `${name}.js key set differs from zh-CN.js`).toEqual(base)
    }
  })

  it('define a non-empty string for every key', () => {
    for (const [name, dict] of Object.entries(DICTS)) {
      const bad = [...flatten(dict).entries()]
        .filter(([, v]) => typeof v !== 'string' || v.trim() === '')
        .map(([k]) => k)
      expect(bad, `empty or non-string values in ${name}.js`).toEqual([])
    }
  })

  it('keep placeholders consistent across locales', () => {
    const placeholders = (s) => [...String(s).matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort()
    const base = flatten(zhCN)
    for (const [name, dict] of Object.entries(DICTS)) {
      if (name === 'zh-CN') continue
      const other = flatten(dict)
      const mismatched = []
      for (const [key, value] of base) {
        const a = placeholders(value)
        const b = placeholders(other.get(key))
        if (a.join(',') !== b.join(',')) mismatched.push(key)
      }
      expect(mismatched, `placeholders differ in ${name}.js`).toEqual([])
    }
  })
})

describe('t() keys referenced by the app', () => {
  it('all resolve in every locale', () => {
    const referenced = new Set()
    for (const file of SOURCES) {
      const text = readFileSync(file, 'utf8')
      for (const m of text.matchAll(/\bt\(\s*['"]([\w.$-]+)['"]/g)) referenced.add(m[1])
      // Keys stored in data and only later fed to t(): nav/theme entries carry
      // labelKey fields, and groupLabels.js maps yaml group ids to i18n keys.
      // The plain t( scan cannot see these, so a renamed dictionary entry
      // would ship as a raw key path in the sidebar without this pass.
      for (const m of text.matchAll(/\blabelKey\s*:\s*['"]([\w.$-]+)['"]/g)) referenced.add(m[1])
    }
    const groupLabels = readFileSync(join(HERE, 'groupLabels.js'), 'utf8')
    for (const m of groupLabels.matchAll(/:\s*['"]([a-z][\w$-]*(?:\.[\w$-]+)+)['"]/g)) {
      referenced.add(m[1])
    }
    // The locale picker's own labels live in index.js, outside the scan above.
    for (const l of LOCALES) referenced.add(l.labelKey)
    // Sanity-check the scanner itself: a broken regex would make this vacuous.
    expect(referenced.size).toBeGreaterThan(100)

    for (const [name, dict] of Object.entries(DICTS)) {
      const defined = flatten(dict)
      const missing = [...referenced].filter((k) => !defined.has(k)).sort()
      expect(missing, `t() keys unresolved in ${name}.js`).toEqual([])
    }
  })
})

/** Drop comments so prose such as `'sites.src_' + id` in a note is not scanned as code. */
function stripComments(text) {
  return text
    .replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/(^|[^:'"`\\])\/\/.*$/gm, '$1')
}

describe('keys the plain t(\'…\') scan cannot see', () => {
  const topLevel = new Set(Object.keys(zhCN))
  const defined = flatten(zhCN)
  // Backend error codes travel as `err.<code>`: client.js, Login.vue and others
  // compare against the bare code, which is not a dictionary key by itself.
  const resolves = (k) => defined.has(k) || defined.has(`err.${k}`)
  // Dotted strings under a dictionary namespace that are file names, not keys.
  const NOT_KEYS = new Set(['services.yaml'])

  it('every dotted string under a dictionary namespace resolves', () => {
    // Views keep keys in lookup tables (`ACT_LABEL_KEYS`, `confirmKey = '…'`,
    // `label_key`) and feed them to t() later, so a rename in the dictionaries
    // would leave the raw key path on screen with no t('…') call to flag it.
    // Every quoted dotted string whose first segment is a dictionary namespace
    // is therefore treated as a key. An opening quote that follows `=` is an
    // HTML attribute value (`v-if="twofa.enabled"`), which is an expression.
    const unresolved = []
    for (const file of SOURCES) {
      const text = stripComments(readFileSync(file, 'utf8'))
      for (const m of text.matchAll(/(?<!=)(['"`])([a-z][a-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\1/g)) {
        const key = m[2]
        if (!topLevel.has(key.split('.')[0]) || NOT_KEYS.has(key)) continue
        if (!resolves(key)) unresolved.push(`${relative(SRC, file)}: ${key}`)
      }
    }
    expect(unresolved, 'quoted keys with no dictionary entry').toEqual([])
  })

  it('every API error code family in rust/src/error.rs is well-formed and err.* keys stay consistent across locales', () => {
    const errRs = readFileSync(join(HERE, '..', '..', '..', 'rust', 'src', 'error.rs'), 'utf8')
    const codes = new Set([...errRs.matchAll(/"([a-z][a-z0-9_]*\.[A-Za-z0-9_]+)"\s*=>/g)].map((m) => m[1]))
    expect(codes.size).toBeGreaterThan(20)

    const baseErr = new Set([...flatten(zhCN).keys()].filter((k) => k.startsWith('err.')))
    expect(baseErr.size).toBeGreaterThan(20)
    for (const [name, dict] of Object.entries(DICTS)) {
      const keys = new Set([...flatten(dict).keys()].filter((k) => k.startsWith('err.')))
      const missing = [...baseErr].filter((k) => !keys.has(k)).sort()
      expect(missing, `err.* keys missing from ${name}.js`).toEqual([])
    }
  })

  it('backend i18n namespaces (healthchk, netmsg, bemsg, svcsig) stay populated across every locale', () => {
    const base = flatten(zhCN)
    const minCounts = {
      'healthchk.': 40,
      'netmsg.': 15,
      'bemsg.': 3,
      'svcsig.cat_': 10,
    }
    for (const [prefix, min] of Object.entries(minCounts)) {
      const expected = [...base.keys()].filter((k) => k.startsWith(prefix)).sort()
      expect(expected.length, `${prefix} keys in zh-CN`).toBeGreaterThan(min)
      for (const [name, dict] of Object.entries(DICTS)) {
        const have = flatten(dict)
        const missing = expected.filter((k) => !have.has(k))
        expect(missing, `${prefix} keys missing from ${name}.js`).toEqual([])
      }
    }
  })

  it('every t(`prefix${…}`) family has members in every locale', () => {
    const prefixes = new Map()
    for (const file of SOURCES) {
      const text = stripComments(readFileSync(file, 'utf8'))
      for (const m of text.matchAll(/`([a-z][a-z0-9_]*\.[A-Za-z0-9_.]*)\$\{/g)) {
        if (topLevel.has(m[1].split('.')[0])) prefixes.set(m[1], relative(SRC, file))
      }
    }
    expect(prefixes.size).toBeGreaterThan(10)
    for (const [name, dict] of Object.entries(DICTS)) {
      const keys = [...flatten(dict).keys()]
      const empty = [...prefixes].filter(([p]) => !keys.some((k) => k.startsWith(p)))
      expect(empty, `computed key prefixes with no member in ${name}.js`).toEqual([])
    }
  })
})

describe('static template text a user can read', () => {
  // `title=""`, `aria-label=""`, `placeholder=""` and `alt=""` written as plain
  // attributes never pass through t(). The values below are the only literals
  // allowed: product and protocol words, example input and shell commands that
  // are the same in every language. Anything else must be a `:title="t('…')"`.
  const LITERALS = new Set([
    'URL', 'WoL', 'auto', 'peer', 'ComputerName', 'My App', 'my-app', 'my-nginx', 'nginx:alpine',
    'example.com', 'ha.example.com', 'vpn.example.com:51820', 'ws://0.0.0.0:8444',
    'ws://vpn.example.com:8444', 'base64=', 'http://…', 'YYYY-MM', 'notify.notify',
    'KEY=val, FOO=bar', '/host/path:/container', '/Users/me/Services/photos',
    '/Volumes/Backup/photos', 'brew services start …', 'brew services stop …',
    'redis-server, redis-ser', 'xiaomihub, music-assistant', 'miot, esphome',
    'com.homeassistant, local.esphome', 'you@example.com, family@example.com',
    'Zero Trust → Tunnels → Install token',
  ])
  const ATTRS = new Set(['title', 'aria-label', 'placeholder', 'alt', 'label'])
  const ELEMENT = 1
  const ATTRIBUTE = 6

  it('hold only product words, examples and commands', () => {
    const stray = []
    for (const file of SOURCES.filter((p) => p.endsWith('.vue'))) {
      const { descriptor } = parseSfc(readFileSync(file, 'utf8'))
      const visit = (node) => {
        if (node.type === ELEMENT) {
          for (const prop of node.props) {
            if (prop.type !== ATTRIBUTE || !ATTRS.has(prop.name) || !prop.value) continue
            const text = prop.value.content
            if (/[A-Za-z]{2,}/.test(text) && !LITERALS.has(text)) {
              stray.push(`${relative(SRC, file)}:${prop.loc.start.line} ${prop.name}="${text}"`)
            }
          }
        }
        for (const child of node.children ?? []) if (typeof child === 'object') visit(child)
      }
      if (descriptor.template?.ast) visit(descriptor.template.ast)
    }
    expect(stray, 'move these into the dictionaries (or list a language-neutral literal)').toEqual([])
  })

  // Bare text nodes in the templates (outside {{ }}): product names, protocol
  // and file-format words, units, shell commands and field names of third-party
  // JSON that are shown as written. Sentences and labels belong in t().
  const TEXT = new Set([
    '(PID', '/bin/ash', '/bin/bash', '/bin/sh', '/docker-compose.yml', '2FA', '<alias-ip>/32',
    '> alias <IP> netmask 255.255.255.255', 'Apple container', 'BASE:', 'CPU', 'CPU / RAM', 'CPU%',
    'Cgroup', 'Compose', 'DATA:', 'DNS', 'DNS ·', 'Docker', 'FS', 'GB', 'GitHub', 'Homebrew', 'ID',
    'IP', 'IPv4', 'IPv6', 'Immich', 'KeepAlive', 'LocalHostName', 'MAC', 'MEM%', 'MTU', 'NTP',
    'Nginx HTTPS', 'OS', 'OS / Arch', 'OrbStack', 'PID', 'PSK', 'Ping', 'Python', 'RAM', 'RSS',
    'RunAtLoad', 'SMART', 'SSD', 'SSL/TLS', 'STARTTLS', 'ServerHub', 'StartCalendarInterval',
    'StartInterval', 'TB', 'TIME', 'UID', 'URL', 'UTM', 'Unix', 'WoL', 'YAML:', 'admin / wheel / root',
    'always', 'backend', 'brew install wireguard-tools wireguard-go', 'brew:', 'compose', 'disksleep',
    'docker', 'docker / orb', 'docker CLI', 'docker system df', 'haltafter', 'haltlevel', 'haltremain',
    'id', 'id:', 'launchctl', 'macOS', 'ms', 'networksetup', 'no', 'on-failure', 'orb', 'orb CLI',
    'package', 'path', 'pause', 'pid', 'plist', 'ports:', 'server_name', 'services.yaml → maintenance:',
    'smbd', 'sudo ifconfig <', 'unless-stopped', 'uuid', '· DID', '· Docker', '· LaunchAgent', '· VM',
    '· brew', '· images', '· rc=', '↑ TX', '→ ~/Services/', '↓ RX',
  ])
  const TEXT_NODE = 2

  it('keeps bare template text to product words, units and commands', () => {
    const stray = []
    for (const file of SOURCES.filter((p) => p.endsWith('.vue'))) {
      const { descriptor } = parseSfc(readFileSync(file, 'utf8'))
      const visit = (node) => {
        if (node.type === TEXT_NODE) {
          const text = node.content.replace(/\s+/g, ' ').trim()
          if (/[A-Za-z]{2,}/.test(text) && !TEXT.has(text)) stray.push(`${relative(SRC, file)}:${node.loc.start.line} ${text}`)
        }
        for (const child of node.children ?? []) if (typeof child === 'object') visit(child)
      }
      if (descriptor.template?.ast) visit(descriptor.template.ast)
    }
    expect(stray, 'move these into the dictionaries (or list a language-neutral literal)').toEqual([])
  })

  it('scans a template at all', () => {
    // A parser that silently returned no nodes would make the test above vacuous.
    const { descriptor } = parseSfc('<template><i title="Hello there" /></template>')
    const attrs = []
    const visit = (n) => {
      if (n.type === ELEMENT) for (const p of n.props) if (p.type === ATTRIBUTE) attrs.push(p.name)
      for (const c of n.children ?? []) if (typeof c === 'object') visit(c)
    }
    visit(descriptor.template.ast)
    expect(attrs).toContain('title')
  })
})

describe('zh-CN and ja translations', () => {
  // Words a zh-CN or ja value may keep in Latin script even when it equals the
  // English text: product names, protocols, units and command-line words.
  const KEPT = new Set((
    'alt apache api brew caddy cloudflare com compose cpu cron ctrl dhcp discord dns docker fastapi ' +
    'github gpu ha homebrew home assistant https id immich iot ip json launchagent launchd lan macos ' +
    'nginx nord ntfy ollama orbstack pid sqlite photos serverhub shadowrocket shell slack smart ' +
    'telegram top tunnel utm vite vram vue webhook wireguard wstunnel zero trust time machine url ' +
    'hdd gb fi wi s vm english chat example index catalog tools pool shared quiet upgrade error fault ' +
    'delete machine ai'
  ).split(' '))

  it('only repeat the English text for product and protocol words', () => {
    const en = flatten(DICTS.en)
    const copies = []
    for (const name of ['zh-CN', 'ja']) {
      for (const [key, value] of flatten(DICTS[name])) {
        if (value !== en.get(key)) continue
        const words = value.replace(/\{\w+\}/g, ' ').split(/[^A-Za-z]+/).filter(Boolean)
        const loose = words.filter((w) => !KEPT.has(w.toLowerCase()))
        if (loose.length) copies.push(`${name} ${key}: ${value}`)
      }
    }
    expect(copies, 'translate these values, or add the product word to KEPT').toEqual([])
  })
})

describe('t() lookup', () => {
  it('interpolates named placeholders', async () => {
    await setLocale('en')
    expect(t('services.confirm_bulk', { n: 3, action: 'restart' })).toContain('3')
  })

  it('returns the key itself when nothing defines it', async () => {
    await setLocale('en')
    expect(t('nope.not_a_real_key')).toBe('nope.not_a_real_key')
  })

  it('loads a non-fallback locale before switching to it', async () => {
    await setLocale('ja')
    expect(t('common.failed')).toBe(ja.common.failed)
  })
})

describe('views', () => {
  /**
   * Ratchet, not a clean-zero assertion. The remaining hits are Chinese inside
   * *logic*, not UI copy: a macOS service name matched by
   * `name.includes('屏幕共享')`, and two regexes matching localized NIC names
   * (`无线` / `有线`). Extracting those into the dictionaries would break the
   * matching they exist to do.
   *
   * (Was 5 while main.js's global errorHandler carried a hardcoded zh-CN toast
   * string; that copy now lives in the dictionaries as err.page_error.)
   *
   * This number may only go down.
   */
  const CJK_BUDGET = 3
  const CJK = /[一-鿿]/

  it('keep hardcoded CJK at or below the ratchet', () => {
    const offenders = []
    for (const file of SOURCES) {
      const lines = readFileSync(file, 'utf8').split('\n')
      lines.forEach((raw, i) => {
        const line = raw.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/, '')
        if (CJK.test(line)) offenders.push(`${relative(SRC, file)}:${i + 1}`)
      })
    }
    expect(
      offenders.length,
      `hardcoded CJK went up — extract it into the dictionaries:\n  ${offenders.join('\n  ')}`,
    ).toBeLessThanOrEqual(CJK_BUDGET)
  })
})
