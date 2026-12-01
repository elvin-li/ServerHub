/**
 * vite.config.js builds with __VUE_OPTIONS_API__ = false, which removes Vue's
 * Options API runtime from the vendor chunk. A component written with
 * data()/methods/computed/watch/mixins would then render but silently do
 * nothing, so every SFC must stay <script setup> with no `export default {}`
 * options object (setup() and render functions are unaffected).
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

function sfcFiles(dir) {
  const out = []
  for (const name of readdirSync(dir)) {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) out.push(...sfcFiles(path))
    else if (name.endsWith('.vue')) out.push(path)
  }
  return out
}

describe('no Options API components', () => {
  const files = sfcFiles(join(__dirname))

  it('finds the single-file components', () => {
    expect(files.length).toBeGreaterThan(30)
  })

  it.each(files.map((f) => [f.slice(__dirname.length + 1), f]))('%s uses <script setup> only', (_name, file) => {
    const source = readFileSync(file, 'utf8')
    const scripts = [...source.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)]
    for (const [, attrs, body] of scripts) {
      expect(attrs).toMatch(/\bsetup\b/)
      expect(body).not.toMatch(/export\s+default\s*\{/)
      expect(body).not.toMatch(/defineComponent\s*\(/)
    }
  })
})
