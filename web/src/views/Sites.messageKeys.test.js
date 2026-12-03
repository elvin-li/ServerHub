/**
 * A site row's `detail` carries `detail_key` / `params` (hub/msg_i18n.py
 * `text_keys`). The page shows the dictionary text in the panel language and
 * the English `detail` when the key is unknown or absent.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getSites: vi.fn(),
  getSiteConfig: vi.fn(),
  testNginx: vi.fn(),
  reloadNginx: vi.fn(),
}))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal()), ...api }))

import Sites from './Sites.vue'
const { setLocale } = await import('../i18n/index.js')

const SOCK = '/tmp/x.sock'
const PAYLOAD = {
  sites: [
    {
      id: 'k1', name: 'sock.example.com', source: 'cloudflared', status: 'warn', actions: [],
      detail: `service unix:${SOCK} · socket missing`,
      detail_key: 'bemsg.service_socket_missing', params: { service: `unix:${SOCK}` },
    },
    {
      id: 'k2', name: '*.example.com', source: 'cloudflared', status: 'ok', actions: [],
      detail: 'wildcard hostname · service hello_world',
      detail_key: 'bemsg.wildcard_service', params: { service: 'hello_world' },
    },
    {
      id: 'k3', name: 'unknown.example.com', source: 'cloudflared', status: 'ok', actions: [],
      detail: 'service hello_world', detail_key: 'bemsg.no_such_entry', params: { service: 'hello_world' },
    },
    { id: 'k4', name: 'old.example.com', source: 'nginx', status: 'ok', detail: 'HTTP 200', actions: ['reload'] },
  ],
  sources: [],
}

async function rows(locale) {
  await setLocale('en')
  await setLocale(locale)
  api.getSites.mockResolvedValue(PAYLOAD)
  const w = mount(Sites, {
    global: { provide: { toast: vi.fn() }, stubs: { LoadFailure: true, SkeletonLoader: true } },
  })
  await flushPromises()
  const text = w.findAll('[data-test="site-row"]').map((r) => r.find('.sub[style]').text())
  return { w, text }
}

afterEach(async () => {
  vi.clearAllMocks()
  vi.unstubAllGlobals()
  await setLocale('en')
})

describe('Sites detail text', () => {
  it('shows the English detail word for word in en', async () => {
    const { w, text } = await rows('en')
    expect(text).toEqual(PAYLOAD.sites.map((s) => s.detail))
    w.unmount()
  })

  it('translates a keyed detail in zh-CN and ja and keeps the rest English', async () => {
    for (const [locale, first, second] of [
      ['zh-CN', `服务 unix:${SOCK} · 套接字缺失`, '通配主机名 · 服务 hello_world'],
      ['ja', `サービス unix:${SOCK} · ソケットが見つかりません`, 'ワイルドカードホスト名 · サービス hello_world'],
    ]) {
      const { w, text } = await rows(locale)
      expect(text).toEqual([first, second, 'service hello_world', 'HTTP 200'])
      w.unmount()
    }
  })

  it('finds a site by its translated detail', async () => {
    const { w } = await rows('zh-CN')
    await w.find('input[type="search"], input[type="text"]').setValue('套接字')
    expect(w.findAll('[data-test="site-row"]')).toHaveLength(1)
    w.unmount()
  })

  it('shows the nginx reload answer in the page language, tool output kept', async () => {
    for (const [locale, text] of [['en', 'Reloaded\nsyntax ok'], ['zh-CN', '已重载\nsyntax ok'], ['ja', '再読み込みしました\nsyntax ok']]) {
      vi.stubGlobal('confirm', () => true)
      const { w } = await rows(locale)
      api.reloadNginx.mockResolvedValue({
        ok: true, message: 'Reloaded\nsyntax ok', message_key: 'bemsg.nginx_reloaded', params: { output: 'syntax ok' },
      })
      await w.findAll('.toolbar button')[2].trigger('click')
      await flushPromises()
      expect(w.find('.sites-msg').text()).toBe(text)
      w.unmount()
    }
  })
})
