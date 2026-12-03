/**
 * Results of network actions carry the English `message` plus `message_key` /
 * `params` (hub/msg_i18n.py). The page shows the dictionary text in the panel
 * language, the English text when the key is unknown or absent (an older
 * panel), and a tool's own output as printed.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getSystemNetwork: vi.fn(),
  setNetworkDhcp: vi.fn(),
  setNetworkServiceOrder: vi.fn(),
  setWifiPower: vi.fn(),
  switchNetworkProfile: vi.fn(),
}))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal()), ...api }))

import Network from './Network.vue'
const { setLocale } = await import('../i18n/index.js')

const OVERVIEW = {
  ts: '20:00:00', interfaces: [], services: [], listening: [], routes: [],
  default_route: { gateway: '192.168.1.1', interface: 'en7' },
  docker_ports: [], docker_networks: [], interface_addresses: [], hardware_ports: [], wifi_power: null,
}

async function mountNetwork(locale) {
  await setLocale('en')
  await setLocale(locale)
  vi.stubGlobal('confirm', () => true)
  api.getSystemNetwork.mockResolvedValue(OVERVIEW)
  const toast = vi.fn()
  const w = mount(Network, {
    global: { provide: { toast }, stubs: { RouterLink: { template: '<a><slot /></a>' } } },
  })
  await flushPromises()
  return { w, toast }
}

afterEach(async () => {
  vi.clearAllMocks()
  vi.unstubAllGlobals()
  await setLocale('en')
})

const PROFILE = {
  ok: true,
  message: 'enable Wi-Fi: Enabled Wi-Fi; enable Wi-Fi radio: Wi-Fi on; disable LAN: Disabled LAN; set service order: Service order updated; rebind aliases: Preferred interface en0 (Wi-Fi) · done',
  steps: [
    { step: 'enable Wi-Fi', step_key: 'netmsg.step_enable', ok: true, message: 'Enabled Wi-Fi', message_key: 'netmsg.service_enabled', params: { name: 'Wi-Fi', service: 'Wi-Fi' } },
    { step: 'enable Wi-Fi radio', step_key: 'netmsg.step_wifi_radio', ok: true, message: 'Wi-Fi on', message_key: 'netmsg.wifi_on' },
    { step: 'disable LAN', step_key: 'netmsg.step_disable', ok: true, message: 'Disabled LAN', message_key: 'netmsg.service_disabled', params: { name: 'LAN', service: 'LAN' } },
    { step: 'set service order', step_key: 'netmsg.step_order', ok: true, message: 'Service order updated', message_key: 'netmsg.order_updated' },
    { step: 'rebind aliases', step_key: 'netmsg.step_rebind', ok: true, message: 'Preferred interface en0 (Wi-Fi) · done', message_key: 'netmsg.autobind_done', params: { target: 'en0', service: 'Wi-Fi' } },
  ],
}

describe('Network action messages', () => {
  it('rebuilds the profile line word for word in en', async () => {
    const { w } = await mountNetwork('en')
    api.switchNetworkProfile.mockResolvedValue(PROFILE)
    await w.vm.applyProfile('wifi_only')
    await flushPromises()
    expect(w.vm.msg).toBe(PROFILE.message)
    w.unmount()
  })

  it('translates the profile line in zh-CN and ja', async () => {
    for (const [locale, parts] of [
      ['zh-CN', ['启用 Wi-Fi: 已启用 Wi-Fi', '开启 Wi-Fi 无线: Wi-Fi 已开启', '停用 LAN: 已停用 LAN', '设置服务顺序: 服务顺序已更新', '重新绑定别名: 首选接口 en0（Wi-Fi）· 完成']],
      ['ja', ['Wi-Fi を有効化: Wi-Fi を有効にしました', 'Wi-Fi 無線をオン: Wi-Fi をオンにしました', 'LAN を無効化: LAN を無効にしました', 'サービス順序を設定: サービスの順序を更新しました', 'エイリアスを再バインド: 優先インターフェース en0（Wi-Fi）· 完了']],
    ]) {
      const { w } = await mountNetwork(locale)
      api.switchNetworkProfile.mockResolvedValue(PROFILE)
      await w.vm.applyProfile('wifi_only')
      await flushPromises()
      expect(w.vm.msg).toBe(parts.join('; '))
      w.unmount()
    }
  })

  it('keeps an older panel\'s joined English message when no step has a key', async () => {
    const { w } = await mountNetwork('zh-CN')
    api.switchNetworkProfile.mockResolvedValue({
      ok: true, message: 'enable LAN: Enabled LAN',
      steps: [{ step: 'enable LAN', ok: true, message: 'Enabled LAN' }],
    })
    await w.vm.applyProfile('ethernet')
    await flushPromises()
    expect(w.vm.msg).toBe('enable LAN: Enabled LAN')
    w.unmount()
  })

  it('translates a soft failure toast and the message box', async () => {
    const { w, toast } = await mountNetwork('zh-CN')
    api.setWifiPower.mockResolvedValue({ ok: false, on: null, device: null, message: 'No Wi-Fi adapter found', message_key: 'netmsg.no_wifi' })
    await w.vm.wifi('on')
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('❌ 未找到 Wi-Fi 网卡')
    w.unmount()
  })

  it('fills params and leaves a tool\'s own output alone', async () => {
    const { w, toast } = await mountNetwork('ja')
    api.setNetworkDhcp.mockResolvedValue({ ok: false, message: 'networksetup timed out after 15s; the change may have been applied, refresh to see the current state', message_key: 'netmsg.timed_out', params: { timeout: '15' } })
    await w.vm.setDhcp({ name: 'LAN' })
    await flushPromises()
    expect(w.vm.msg).toContain('15 秒でタイムアウト')
    api.setNetworkDhcp.mockResolvedValue({ ok: false, message: '** Error: bad service' })
    await w.vm.setDhcp({ name: 'LAN' })
    await flushPromises()
    expect(w.vm.msg).toBe('** Error: bad service')
    expect(toast).toHaveBeenLastCalledWith('❌ ** Error: bad service')
    w.unmount()
  })

  it('shows the English text for a key this build does not know', async () => {
    const { w } = await mountNetwork('zh-CN')
    api.setNetworkDhcp.mockResolvedValue({ ok: false, message: 'Something new', message_key: 'netmsg.not_there' })
    await w.vm.setDhcp({ name: 'LAN' })
    await flushPromises()
    expect(w.vm.msg).toBe('Something new')
    w.unmount()
  })
})
