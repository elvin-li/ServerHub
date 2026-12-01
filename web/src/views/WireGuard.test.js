import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

// The whole point of this file: nothing mounted WireGuard.vue, so a runtime error
// in it (a bad default import, a missing helper, a throw during setup) shipped
// silently — the a11y suite only reads the source statically.
const api = vi.hoisted(() => ({
  getWireguard: vi.fn(),
  getWireguardReadiness: vi.fn(),
  getWireguardSettings: vi.fn(),
  getWireguardNextIp: vi.fn(),
  getWireguardConf: vi.fn(),
  getWireguardPeerConfig: vi.fn(),
  addWireguardPeer: vi.fn(),
  batchAddWireguardPeers: vi.fn(),
  deleteWireguardPeer: vi.fn(),
  importWireguardPeer: vi.fn(),
  setWireguardPsk: vi.fn(),
  controlWireguardInterface: vi.fn(),
  syncWireguard: vi.fn(),
  pingWireguardPeers: vi.fn(),
  putWireguardSettings: vi.fn(),
  setWireguardForwarding: vi.fn(),
  remediateWireguard: vi.fn(),
  wireguardPeerDownloadUrl: vi.fn(() => '/download'),
}))
vi.mock('../api/client', () => api)
vi.mock('../i18n', () => ({
  injectI18n: () => ({
    t: (key, params = {}) => Object.entries(params).reduce(
      (text, [name, value]) => text.replace(`{${name}}`, value),
      key,
    ),
  }),
}))
vi.mock('../lib/poll', () => ({ startVisibleInterval: () => () => {} }))

import WireGuard from './WireGuard.vue'

function status(overrides = {}) {
  return {
    ts: '2026-08-05 12:00:00',
    installed: true,
    install: { installed: true, tools_version: 'wireguard-tools v1.0' },
    interface: 'wg0',
    running: false,
    state_error: '',
    listen_port: 51821,
    public_key: 'Orpt/ZFGi6y2QTZ/fGd+iW0ZAHvZzIGbN5yLkcOnth0=',
    address: '10.10.0.1/24',
    subnet: '10.10.0.0/24',
    mtu: 1280,
    dns: '1.1.1.1',
    endpoint: '',
    peers: [],
    peer_count: 0,
    active_count: 0,
    stale_count: 0,
    keepalive_missing: 0,
    unknown_count: 0,
    reissuable_count: 0,
    ...overrides,
  }
}

function readiness(overrides = {}) {
  return {
    checks: [
      { id: 'installed', ok: true, level: 'error', detail: 'v1.0' },
      { id: 'endpoint', ok: false, level: 'error', detail: '' },
      { id: 'forwarding', ok: false, level: 'error', detail: 'net.inet.ip.forwarding' },
      { id: 'nat', ok: false, level: 'error', detail: '/etc/pf.anchors/x -> en0' },
    ],
    ready: false,
    blocking: ['endpoint', 'forwarding', 'nat'],
    warnings: [],
    forwarding: false,
    pf_enabled: false,
    nat: { complete: false },
    daemon: { installed: false },
    peer_origin: { conflict: false, foreign: 0, total: 0 },
    wan_interface: 'en0',
    endpoint: '',
    ...overrides,
  }
}

async function mountView(overrides = {}, readyOverrides = {}) {
  api.getWireguard.mockResolvedValue(status(overrides))
  api.getWireguardReadiness.mockResolvedValue(readiness(readyOverrides))
  api.getWireguardSettings.mockResolvedValue({ settings: { subnet: '10.10.0.0/24' } })
  api.getWireguardNextIp.mockResolvedValue({ next_ip: '10.10.0.2/32' })
  const toast = vi.fn()
  const wrapper = mount(WireGuard, { global: { provide: { toast } } })
  await flushPromises()
  return { wrapper, toast }
}

describe('WireGuard page', () => {
  beforeEach(() => {
    for (const fn of Object.values(api)) {
      if (typeof fn?.mockReset === 'function') fn.mockReset()
    }
    api.wireguardPeerDownloadUrl.mockReturnValue('/download')
  })

  it('mounts without throwing and renders the server card', async () => {
    const { wrapper, toast } = await mountView()
    expect(wrapper.text()).toContain('51821')
    expect(wrapper.text()).toContain('10.10.0.1/24')
    // A thrown setup error surfaces as an error toast rather than a mount failure.
    expect(toast).not.toHaveBeenCalled()
  })

  it('surfaces blocking readiness gaps instead of claiming the tunnel works', async () => {
    const { wrapper } = await mountView()
    expect(wrapper.text()).toContain('wg.not_ready')
    expect(wrapper.text()).toContain('wg.check_forwarding')
    expect(wrapper.text()).toContain('wg.check_nat')
  })

  it('does not offer Start or claim no peers before the first status arrives', async () => {
    let resolveStatus
    api.getWireguard.mockReturnValue(new Promise((resolve) => { resolveStatus = resolve }))
    api.getWireguardReadiness.mockResolvedValue(readiness())
    api.getWireguardSettings.mockResolvedValue({ settings: {} })
    api.getWireguardNextIp.mockResolvedValue({ next_ip: '' })
    const wrapper = mount(WireGuard, { global: { provide: { toast: vi.fn() } } })
    await flushPromises()

    expect(wrapper.find('.wg-start').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('wg.no_peers')

    resolveStatus(status())
    await flushPromises()
    expect(wrapper.find('.wg-start').exists()).toBe(true)
    wrapper.unmount()
  })

  it('shows a retryable banner when the first status read fails', async () => {
    api.getWireguard.mockRejectedValue(new Error('backend unreachable'))
    api.getWireguardReadiness.mockResolvedValue(readiness())
    api.getWireguardSettings.mockResolvedValue({ settings: {} })
    const wrapper = mount(WireGuard, { global: { provide: { toast: vi.fn() } } })
    await flushPromises()

    expect(wrapper.html()).toContain('load-failure')
    expect(wrapper.text()).not.toContain('wg.no_peers')
    expect(wrapper.find('.wg-start').exists()).toBe(false)
    wrapper.unmount()
  })

  it('marks stale rows with the failure banner when a refresh fails', async () => {
    // The banner used to be gated on `loadError && !data`, so once a status
    // had ever loaded, a failing 20s poll left stale peer rows and a stale
    // Running badge on screen with nothing marking them as such. LoadFailure
    // is role="alert", so the failure is also announced to assistive tech.
    const { wrapper } = await mountView({
      peer_count: 1,
      peers: [{
        pubkey: 'cwhX5s68aveCxaGMuNhXhxCyyMV4qhWPiYZwjrZ1nis=',
        name: 'phone', mode: 'split', allowed_ips: '10.10.0.2/32',
        endpoint: '', last_handshake: 0, handshake_age: 0, active: false,
        stale: false, keepalive: '25', psk: false, rx: 0, tx: 0,
        rx_human: '0.0B', tx_human: '0.0B', reissuable: true, known: true,
      }],
    })
    expect(wrapper.find('.load-failure').exists()).toBe(false)

    api.getWireguard.mockRejectedValue(new Error('backend gone'))
    const refreshBtn = wrapper.findAll('button').find((b) => b.text() === 'common.refresh')
    await refreshBtn.trigger('click')
    await flushPromises()

    const banner = wrapper.find('.load-failure')
    expect(banner.exists()).toBe(true)
    expect(banner.attributes('role')).toBe('alert')
    // The previously fetched rows stay: they are the best data available.
    expect(wrapper.text()).toContain('phone')
    expect(wrapper.text()).toContain('10.10.0.2/32')
    wrapper.unmount()
  })

  it('tells the operator when wireguard-tools is absent', async () => {
    const { wrapper } = await mountView({ installed: false, install: { installed: false } })
    expect(wrapper.text()).toContain('wg.not_installed_title')
  })

  it('renders a peer row with traffic and handshake state', async () => {
    const { wrapper } = await mountView({
      running: true,
      peer_count: 1,
      active_count: 1,
      peers: [{
        pubkey: 'cwhX5s68aveCxaGMuNhXhxCyyMV4qhWPiYZwjrZ1nis=',
        name: 'phone', mode: 'split', allowed_ips: '10.10.0.2/32',
        endpoint: '203.0.113.9:2854', last_handshake: 1785834615,
        handshake_age: 42, active: true, stale: false, keepalive: '25',
        psk: false, rx: 1024, tx: 2048, rx_human: '1.0K', tx_human: '2.0K',
        reissuable: true, known: true,
      }],
    })
    expect(wrapper.text()).toContain('phone')
    expect(wrapper.text()).toContain('10.10.0.2/32')
    expect(wrapper.text()).toContain('2.0K')
  })

  it('shows the live wstunnel layout on the page', async () => {
    const { wrapper } = await mountView({
      running: true,
      wstunnel: {
        enabled: true,
        configured: true,
        running: true,
        listen: 'ws://0.0.0.0:8444',
        public: 'ws://elvin.top:8444',
        restrict_to: '192.168.1.206:51821',
        port: 8444,
        aligned: true,
        stable_restrict: false,
        stale_restrict: false,
        needs_apply: false,
        needs_stabilize: true,
        client_command: 'wstunnel client -L udp://127.0.0.1:51821:192.168.1.206:51821 ws://elvin.top:8444',
      },
    })
    expect(wrapper.text()).toContain('wg.wstunnel_title')
    expect(wrapper.text()).toContain('ws://0.0.0.0:8444')
    expect(wrapper.text()).toContain('192.168.1.206:51821')
    expect(wrapper.text()).toContain('wg.wstunnel_short')
    expect(wrapper.text()).toContain('wg.wstunnel_unstable')
    expect(wrapper.find('button.wg-stabilize-wstunnel').exists()).toBe(true)
  })

  it('hides the wstunnel export format until obfuscation is on', async () => {
    const { wrapper } = await mountView({ running: true })
    api.addWireguardPeer.mockResolvedValue({
      ok: true, name: 'laptop', ip: '10.10.0.3/32', pub: 'PUB=',
      mode: 'split', psk: '', client_conf: '[Interface]\nPrivateKey = x\n',
      reissuable: true, applied: false, endpoint_configured: true,
    })
    const inputs = wrapper.findAll('input[type="text"]')
    await inputs[0].setValue('laptop')
    const createBtn = wrapper.findAll('button').find((b) => b.text() === 'wg.create')
    await createBtn.trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('wg.fmt_wg')
    expect(wrapper.text()).not.toContain('wg.fmt_wst')
  })

  it('flags peers copied from another server', async () => {
    const { wrapper } = await mountView({}, {
      peer_origin: { conflict: true, foreign: 5, total: 5, foreign_keys: [] },
    })
    expect(wrapper.text()).toContain('wg.foreign_peers_title')
  })

  it('spells each ping outcome for screen readers, not just an LED colour', async () => {
    // Unlike the peers table there is no textual badge in the ping-result
    // rows: reachability lived in the LED class alone, invisible to AT.
    const { wrapper } = await mountView({ running: true })
    api.pingWireguardPeers.mockResolvedValue({
      reachable: 1,
      total: 2,
      results: [
        { pubkey: 'A=', name: 'phone', ip: '10.10.0.2', reachable: true, latency_ms: 12 },
        { pubkey: 'B=', name: 'laptop', ip: '10.10.0.3', reachable: false, latency_ms: null },
      ],
    })
    const pingBtn = wrapper.findAll('button').find((b) => b.text() === 'wg.ping')
    await pingBtn.trigger('click')
    await flushPromises()

    const spelled = wrapper.findAll('.sr-only').map((s) => s.text())
    expect(spelled).toContain('wg.reachable')
    expect(spelled).toContain('wg.unreachable')
  })

  it('creates a peer and shows its config', async () => {
    const { wrapper } = await mountView()
    api.addWireguardPeer.mockResolvedValue({
      ok: true, name: 'laptop', ip: '10.10.0.3/32', pub: 'PUB=',
      mode: 'split', psk: '', client_conf: '[Interface]\nPrivateKey = x\n',
      reissuable: true, applied: false, endpoint_configured: true,
    })
    vi.spyOn(window, 'confirm').mockReturnValue(true)

    const inputs = wrapper.findAll('input[type="text"]')
    await inputs[0].setValue('laptop')
    const createBtn = wrapper.findAll('button').find((b) => b.text() === 'wg.create')
    await createBtn.trigger('click')
    await flushPromises()

    expect(api.addWireguardPeer).toHaveBeenCalled()
    expect(wrapper.text()).toContain('[Interface]')
  })
})

describe('WireGuard readiness table', () => {
  beforeEach(() => {
    for (const fn of Object.values(api)) {
      if (typeof fn?.mockReset === 'function') fn.mockReset()
    }
    api.wireguardPeerDownloadUrl.mockReturnValue('/download')
    vi.spyOn(window, 'confirm').mockReturnValue(true)
  })

  /** Rows in the blocking-gaps table, by the check label each one renders. */
  function blockingRows(wrapper) {
    const table = wrapper.findAll('table.dense')[0]
    if (!table) return []
    return table.findAll('tbody tr').map((row) => row.find('strong')?.text() ?? '')
  }

  it('renders one row per problem, not one per check that mentions it', async () => {
    // Several gates sit downstream of one another: NAT cannot load out of a
    // pf.conf pf refuses, and an endpoint cannot resolve correctly if none is
    // set. The server suppresses the downstream check; the page must therefore
    // never receive -- or render -- two rows saying the same thing.
    const { wrapper } = await mountView({}, {
      checks: [
        { id: 'installed', ok: true, level: 'error', detail: 'v1.0' },
        { id: 'endpoint', ok: false, level: 'error', detail: '' },
        { id: 'pf_conf', ok: false, level: 'error', detail: '/etc/pf.conf:12: Rules must be in order' },
      ],
      blocking: ['endpoint', 'pf_conf'],
    })
    const rows = blockingRows(wrapper)
    expect(rows).toHaveLength(2)
    expect(new Set(rows).size).toBe(rows.length)
  })

  it('gives every row a label and a remedy rather than a bare id', async () => {
    const { wrapper } = await mountView({}, {
      checks: [
        { id: 'endpoint_resolves', ok: false, level: 'error', detail: 'vpn.example -> 2001:db8::1 (not this host)' },
        { id: 'pf_conf', ok: false, level: 'error', detail: '/etc/pf.conf:12' },
      ],
      blocking: ['endpoint_resolves', 'pf_conf'],
    })
    const text = wrapper.text()
    // Resolved through the explicit label/fix maps, so a new check id added on the
    // server without a translation shows up here rather than on the page.
    for (const key of [
      'wg.check_endpoint_resolves', 'wg.fix_endpoint_resolves',
      'wg.check_pf_conf', 'wg.fix_pf_conf',
    ]) {
      expect(text).toContain(key)
    }
    expect(text).not.toContain('endpoint_resolves ')
  })

  it('offers the same repair action for a broken pf.conf as for a missing NAT rule', async () => {
    // Installing the NAT rule rewrites /etc/pf.conf in the order pf requires,
    // which is exactly what repairs a file pf is currently refusing.
    const { wrapper } = await mountView({}, {
      checks: [{ id: 'pf_conf', ok: false, level: 'error', detail: '/etc/pf.conf:12' }],
      blocking: ['pf_conf'],
    })
    api.remediateWireguard.mockResolvedValue({ ok: true })
    const install = wrapper.findAll('button').find((b) => b.text() === 'wg.install')
    expect(install).toBeTruthy()
    await install.trigger('click')
    await flushPromises()
    expect(api.remediateWireguard).toHaveBeenCalledWith('nat', true)
  })

  it('does not repeat the foreign-peer finding in the table and its own callout', async () => {
    // The callout below explains the situation and names the keys; the table row
    // could only restate it with less room.
    const { wrapper } = await mountView({}, {
      checks: [
        { id: 'peer_origin', ok: false, level: 'error', detail: '5/5 peers from another server' },
        { id: 'pf_conf', ok: false, level: 'error', detail: '/etc/pf.conf:12' },
      ],
      blocking: ['peer_origin', 'pf_conf'],
      peer_origin: { conflict: true, foreign: 5, total: 5, foreign_keys: [] },
    })
    expect(wrapper.text()).toContain('wg.foreign_peers_title')
    expect(blockingRows(wrapper)).toEqual(['wg.check_pf_conf'])
  })

  it('says nothing when every gate is satisfied', async () => {
    const { wrapper } = await mountView({ running: true }, {
      checks: [{ id: 'installed', ok: true, level: 'error', detail: 'v1.0' }],
      ready: true,
      blocking: [],
    })
    expect(wrapper.text()).not.toContain('wg.not_ready')
  })

  it('keeps warnings out of the blocking table', async () => {
    const { wrapper } = await mountView({}, {
      checks: [
        { id: 'pf_conf', ok: false, level: 'error', detail: '/etc/pf.conf:12' },
        { id: 'boot', ok: false, level: 'warn', detail: '/Library/LaunchDaemons/x.plist' },
      ],
      blocking: ['pf_conf'],
      warnings: ['boot'],
    })
    expect(blockingRows(wrapper)).toEqual(['wg.check_pf_conf'])
  })
})

describe('WireGuard non-blocking warnings', () => {
  beforeEach(() => {
    for (const fn of Object.values(api)) {
      if (typeof fn?.mockReset === 'function') fn.mockReset()
    }
    api.wireguardPeerDownloadUrl.mockReturnValue('/download')
    vi.spyOn(window, 'confirm').mockReturnValue(true)
  })

  /** Rows in the warnings tile, by the check label each one renders. */
  function warningRows(wrapper) {
    const tile = wrapper.findAll('.tile').find((t) => t.text().includes('wg.warnings'))
    if (!tile) return []
    return tile.findAll('tbody tr').map((row) => row.find('strong')?.text() ?? '')
  }

  it('shows warn-level checks, which previously rendered nowhere at all', async () => {
    // The server computed these and the page dropped them, so whether the tunnel
    // survives a reboot was information the operator could not see.
    const { wrapper } = await mountView({ running: true }, {
      checks: [
        { id: 'boot', ok: false, level: 'warn', detail: '/Library/LaunchDaemons/x.plist' },
      ],
      ready: true,
      blocking: [],
      warnings: ['boot'],
    })
    expect(warningRows(wrapper)).toEqual(['wg.check_boot'])
    expect(wrapper.text()).toContain('wg.fix_boot')
  })

  it('offers boot persistence, an action the API had and the page could not reach', async () => {
    const { wrapper } = await mountView({ running: true }, {
      checks: [{ id: 'boot', ok: false, level: 'warn', detail: '/x.plist' }],
      ready: true,
      blocking: [],
      warnings: ['boot'],
    })
    api.remediateWireguard.mockResolvedValue({ ok: true })
    const button = wrapper.find('button.wg-fix-boot')
    expect(button.exists()).toBe(true)
    await button.trigger('click')
    await flushPromises()
    expect(api.remediateWireguard).toHaveBeenCalledWith('daemon', true)
  })

  it('does not restate the interface state, which the status bar already carries', async () => {
    const { wrapper } = await mountView({ running: false }, {
      checks: [
        { id: 'running', ok: false, level: 'warn', detail: 'wg0' },
        { id: 'boot', ok: false, level: 'warn', detail: '/x.plist' },
      ],
      ready: true,
      blocking: [],
      warnings: ['running', 'boot'],
    })
    expect(warningRows(wrapper)).toEqual(['wg.check_boot'])
    // Still stated once, by the status bar and its Start button.
    expect(wrapper.text()).toContain('wg.tunnel_stopped')
  })

  it('keeps blocking gaps out of the warnings tile and vice versa', async () => {
    const { wrapper } = await mountView({}, {
      checks: [
        { id: 'endpoint', ok: false, level: 'error', detail: '' },
        { id: 'boot', ok: false, level: 'warn', detail: '/x.plist' },
      ],
      blocking: ['endpoint'],
      warnings: ['boot'],
    })
    expect(warningRows(wrapper)).toEqual(['wg.check_boot'])
    const blocking = wrapper.findAll('table.dense')[0]
    expect(blocking.text()).toContain('wg.check_endpoint')
    expect(blocking.text()).not.toContain('wg.check_boot')
  })

  it('says nothing when there are no warnings', async () => {
    const { wrapper } = await mountView({ running: true }, {
      checks: [{ id: 'installed', ok: true, level: 'error', detail: 'v1.0' }],
      ready: true,
      blocking: [],
      warnings: [],
    })
    expect(wrapper.text()).not.toContain('wg.warnings')
  })

  it('offers to pin wstunnel to loopback when restrict-to is a LAN address', async () => {
    const { wrapper } = await mountView({ running: true }, {
      checks: [{
        id: 'wstunnel_restrict', ok: false, level: 'warn',
        detail: '192.168.1.206:51821 (use 127.0.0.1:51821)',
      }],
      ready: true,
      blocking: [],
      warnings: ['wstunnel_restrict'],
    })
    api.remediateWireguard.mockResolvedValue({ ok: true })
    expect(wrapper.text()).toContain('wg.check_wstunnel_restrict')
    expect(wrapper.text()).toContain('wg.fix_wstunnel_restrict')
    const button = wrapper.find('button.wg-fix-wstunnel-restrict')
    expect(button.exists()).toBe(true)
    await button.trigger('click')
    await flushPromises()
    expect(api.remediateWireguard).toHaveBeenCalledWith('wstunnel_stabilize', true)
  })

  it('offers to enable pf, since installing the NAT rule is what turns it on', async () => {
    const { wrapper } = await mountView({ running: true }, {
      checks: [{ id: 'pf', ok: false, level: 'warn', detail: 'pfctl status' }],
      ready: true,
      blocking: [],
      warnings: ['pf'],
    })
    api.remediateWireguard.mockResolvedValue({ ok: true })
    const tile = wrapper.findAll('.tile').find((t) => t.text().includes('wg.warnings'))
    const button = tile.findAll('button').find((b) => b.text() === 'wg.enable')
    expect(button).toBeTruthy()
    await button.trigger('click')
    await flushPromises()
    expect(api.remediateWireguard).toHaveBeenCalledWith('nat', true)
  })

  it('does not throw when readiness checks is a leftover mapping', async () => {
    const { wrapper, toast } = await mountView({ running: true }, {
      checks: { 0: { id: 'boot', ok: false, level: 'warn' } },
      ready: true,
      blocking: [],
      warnings: [],
    })
    expect(toast).not.toHaveBeenCalled()
    expect(wrapper.text()).not.toContain('wg.warnings')
    wrapper.unmount()
  })
})

describe('WireGuard changes that did not reach the running tunnel', () => {
  const PEER = {
    pubkey: 'cwhX5s68aveCxaGMuNhXhxCyyMV4qhWPiYZwjrZ1nis=',
    name: 'phone', mode: 'split', allowed_ips: '10.10.0.2/32',
    active: false, stale: false, keepalive: '25', psk: false,
    rx_human: '0', tx_human: '0', reissuable: true, known: true,
  }

  beforeEach(() => {
    for (const fn of Object.values(api)) {
      if (typeof fn?.mockReset === 'function') fn.mockReset()
    }
    api.wireguardPeerDownloadUrl.mockReturnValue('/download')
    vi.spyOn(window, 'confirm').mockReturnValue(true)
  })

  const button = (wrapper, label) => wrapper.findAll('button').find((b) => b.text() === label)

  it('does not claim a revoke worked when the live sync failed', async () => {
    const { wrapper, toast } = await mountView({ running: true, peer_count: 1, peers: [PEER] })
    api.deleteWireguardPeer.mockResolvedValue({ ok: true, pubkey: PEER.pubkey, remaining: 0, applied: false })
    await button(wrapper, 'common.delete').trigger('click')
    await flushPromises()

    const said = toast.mock.calls.map(([text]) => text)
    expect(said).not.toContain('✅ wg.peer_deleted')
    expect(said).toContain('⚠️ wg.not_applied')
    expect(wrapper.find('.wg-not-applied').exists()).toBe(true)
    expect(wrapper.find('.wg-not-applied').text()).toContain('wg.not_applied_hint')
  })

  it('keeps the plain success toast when the change was applied', async () => {
    const { wrapper, toast } = await mountView({ running: true, peer_count: 1, peers: [PEER] })
    api.setWireguardPsk.mockResolvedValue({ ok: true, pubkey: PEER.pubkey, psk: 'K=', op: 'add', applied: true })
    await button(wrapper, 'wg.psk_add').trigger('click')
    await flushPromises()

    expect(toast).toHaveBeenCalledWith('✅ wg.psk_changed')
    expect(wrapper.find('.wg-not-applied').exists()).toBe(false)
  })

  it('flags a PSK change, an import and a batch whose live sync failed', async () => {
    const { wrapper, toast } = await mountView({ running: true, peer_count: 1, peers: [PEER] })
    api.setWireguardPsk.mockResolvedValue({ ok: true, pubkey: PEER.pubkey, psk: '', op: 'add', applied: false })
    await button(wrapper, 'wg.psk_add').trigger('click')
    await flushPromises()
    expect(toast).not.toHaveBeenCalledWith('✅ wg.psk_changed')

    api.importWireguardPeer.mockResolvedValue({ ok: true, pubkey: 'X=', ip: '10.10.0.9/32', name: '', applied: false })
    await wrapper.find('input[placeholder="base64="]').setValue('X=')
    await wrapper.find('input[placeholder="10.10.0.9/32"]').setValue('10.10.0.9/32')
    await button(wrapper, 'wg.import').trigger('click')
    await flushPromises()
    expect(toast).not.toHaveBeenCalledWith('✅ wg.peer_imported')

    api.batchAddWireguardPeers.mockResolvedValue({ ok: true, created: 2, peers: [{ applied: false }, { applied: false }] })
    // The batch tile's button is the second "Create" on the page.
    await wrapper.findAll('button').filter((b) => b.text() === 'wg.create')[1].trigger('click')
    await flushPromises()
    expect(api.importWireguardPeer).toHaveBeenCalled()
    expect(api.batchAddWireguardPeers).toHaveBeenCalled()
    expect(toast.mock.calls.some(([text]) => text.startsWith('✅ wg.batch_created'))).toBe(false)
    expect(toast.mock.calls.filter(([text]) => text === '⚠️ wg.not_applied')).toHaveLength(3)
  })

  it('clears the hint after a successful reload of the running config', async () => {
    const { wrapper } = await mountView({ running: true, peer_count: 1, peers: [PEER] })
    api.deleteWireguardPeer.mockResolvedValue({ ok: true, pubkey: PEER.pubkey, remaining: 0, applied: false })
    await button(wrapper, 'common.delete').trigger('click')
    await flushPromises()
    expect(wrapper.find('.wg-not-applied').exists()).toBe(true)

    api.syncWireguard.mockResolvedValue({ ok: true, applied: true, device: 'utun5' })
    await wrapper.find('.wg-not-applied button.primary').trigger('click')
    await flushPromises()
    expect(api.syncWireguard).toHaveBeenCalled()
    expect(wrapper.find('.wg-not-applied').exists()).toBe(false)
  })

  it('keeps the hint when the reload itself fails', async () => {
    const { wrapper } = await mountView({ running: true, peer_count: 1, peers: [PEER] })
    api.deleteWireguardPeer.mockResolvedValue({ ok: true, pubkey: PEER.pubkey, remaining: 0, applied: false })
    await button(wrapper, 'common.delete').trigger('click')
    await flushPromises()

    api.syncWireguard.mockRejectedValue(new Error('wg syncconf failed'))
    await wrapper.find('.wg-not-applied button.primary').trigger('click')
    await flushPromises()
    expect(wrapper.find('.wg-not-applied').exists()).toBe(true)
  })

  it('lists keys the running tunnel holds that the config no longer has', async () => {
    const { wrapper } = await mountView({
      running: true,
      live_only: ['Orpt/ZFGi6y2QTZ/fGd+iW0ZAHvZzIGbN5yLkcOnth0=', 'cwhX5s68aveCxaGMuNhXhxCyyMV4qhWPiYZwjrZ1nis='],
      live_only_count: 2,
    })
    const box = wrapper.find('.wg-live-only')
    expect(box.exists()).toBe(true)
    expect(box.text()).toContain('wg.live_only_title')
    expect(box.text()).toContain('wg.live_only_hint')
    expect(box.findAll('li')).toHaveLength(2)
    expect(box.text()).toContain('Orpt/ZFGi6y2QTZ/')
    api.syncWireguard.mockResolvedValue({ ok: true, applied: true })
    await box.find('button').trigger('click')
    await flushPromises()
    expect(api.syncWireguard).toHaveBeenCalled()
  })

  it('shows no live-only box when the answer has none or a junk value', async () => {
    for (const value of [[], undefined, 'junk', { 0: 'x' }]) {
      const { wrapper } = await mountView({ running: true, live_only: value })
      expect(wrapper.find('.wg-live-only').exists()).toBe(false)
      wrapper.unmount()
    }
  })
})

describe('WireGuard failed interface actions', () => {
  beforeEach(() => {
    for (const fn of Object.values(api)) {
      if (typeof fn?.mockReset === 'function') fn.mockReset()
    }
    api.wireguardPeerDownloadUrl.mockReturnValue('/download')
    vi.spyOn(window, 'confirm').mockReturnValue(true)
  })

  it('re-reads the state after a restart that failed part-way', async () => {
    const { wrapper, toast } = await mountView({ running: true })
    expect(wrapper.text()).toContain('wg.tunnel_running')
    // The restart stopped the tunnel and `up` failed: the server now says stopped.
    api.getWireguard.mockResolvedValue(status({ running: false }))
    api.controlWireguardInterface.mockRejectedValue(
      new Error('the interface was stopped but did not come back up: timeout'),
    )
    await wrapper.find('button.wg-restart').trigger('click')
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('❌ the interface was stopped but did not come back up: timeout')
    expect(wrapper.text()).toContain('wg.tunnel_stopped')
    expect(wrapper.find('button.wg-start').exists()).toBe(true)
  })
})
