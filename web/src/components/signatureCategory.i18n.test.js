/**
 * A recognised service's category (Databases, Media, ...) arrives as the
 * English name plus `category_key`. The rules card and the detail drawer show
 * the dictionary word; a category an operator typed has no key and is shown as
 * typed; a panel that sends no key still reads in English.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getServiceSignatures: vi.fn(),
  upsertServiceSignature: vi.fn(),
  forgetServiceSignature: vi.fn(),
}))
vi.mock('../api/client', () => api)

import ServiceSignatures from './ServiceSignatures.vue'
import ServiceDetailDrawer from './ServiceDetailDrawer.vue'
const { setLocale } = await import('../i18n/index.js')

afterEach(async () => {
  vi.clearAllMocks()
  await setLocale('en')
})

async function card(locale) {
  await setLocale('en')
  await setLocale(locale)
  api.getServiceSignatures.mockResolvedValue({
    signatures: [
      { slug: 'pg', name: 'PostgreSQL', category: 'Databases', category_key: 'svcsig.cat_databases', ports: [5432] },
      { slug: 'lab', name: 'Lab thing', category: 'Lab gear', ports: [9000] },
      { slug: 'old', name: 'Old panel row', category: 'Media', ports: [9001] },
    ],
    builtin_count: 3,
  })
  const w = mount(ServiceSignatures, { global: { provide: { toast: vi.fn() } } })
  await flushPromises()
  return w
}

describe('signature categories in the panel language', () => {
  it('shows the English name in en', async () => {
    const w = await card('en')
    expect(w.text()).toContain('Databases')
    w.unmount()
  })

  it.each([['zh-CN', '数据库'], ['ja', 'データベース']])('translates a built-in category in %s', async (locale, word) => {
    const w = await card(locale)
    const text = w.text()
    expect(text).toContain(word)
    expect(text).not.toContain('Databases')
    expect(text).toContain('Lab gear') // typed by the operator
    expect(text).toContain('Media') // no key: an older panel
    w.unmount()
  })

  it('translates the category in the drawer\'s "Identified" line', async () => {
    await setLocale('zh-CN')
    const w = mount(ServiceDetailDrawer, {
      props: {
        service: {
          id: 'auto:5432', name: 'listener 5432', kind: 'auto', state: 'ok', actions: ['detail'],
          can_adopt: true,
          adopt_defaults: { id: 'pg', name: 'PostgreSQL', group: 'Apps', url: '', ports: [5432], remember: true },
          signature: { name: 'PostgreSQL', category: 'Databases', category_key: 'svcsig.cat_databases', confidence: 'high' },
        },
        open: true,
        isAdmin: true,
      },
      global: { provide: { toast: vi.fn() } },
    })
    await flushPromises()
    expect(w.text()).toContain('PostgreSQL · 数据库')
    w.unmount()
  })
})
