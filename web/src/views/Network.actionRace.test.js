/**
 * Refresh stays clickable while an action runs (it is bound to `loading`),
 * and refresh() bumped the generation every action checks on its way back.
 * A Refresh during a profile switch dropped the switch's result: no toast,
 * "switching…" left on screen, and the follow-up re-read never scheduled.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getSystemNetwork: vi.fn(),
  addNetworkAlias: vi.fn(),
  connectContainerNetwork: vi.fn(),
  lookupNetworkDns: vi.fn(),
  removeNetworkAlias: vi.fn(),
  runAliasAutoBind: vi.fn(),
  runNetworkFailover: vi.fn(),
  setContainerPorts: vi.fn(),
  setNetworkDhcp: vi.fn(),
  setNetworkDns: vi.fn(),
  setNetworkManual: vi.fn(),
  setNetworkServiceEnabled: vi.fn(),
  setNetworkServiceOrder: vi.fn(),
  setWifiPower: vi.fn(),
  switchNetworkProfile: vi.fn(),
  updateAliasAuto: vi.fn(),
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

import Network from './Network.vue'

function overview({ services = [], wifi_power = null } = {}) {
  return {
    ts: '20:00:00',
    interfaces: [],
    services,
    listening: [],
    routes: [],
    default_route: { gateway: '192.168.1.1', interface: 'en7' },
    docker_ports: [],
    docker_networks: [],
    interface_addresses: [],
    hardware_ports: [],
    wifi_power,
  }
}

let toast
async function mountNetwork(payload) {
  toast = vi.fn()
  api.getSystemNetwork.mockResolvedValue(overview(payload))
  const wrapper = mount(Network, {
    global: {
      provide: { toast },
      stubs: { RouterLink: { template: '<a class="router-link-stub"><slot /></a>' } },
    },
  })
  await flushPromises()
  return wrapper
}


function deferred() {
  let resolve
  const promise = new Promise((r) => { resolve = r })
  return { promise, resolve }
}

afterEach(() => {
  vi.clearAllMocks()
  vi.unstubAllGlobals()
})

describe('Network actions overlapping a Refresh', () => {
  it('reports a profile switch that finished after a manual Refresh', async () => {
    vi.stubGlobal('confirm', () => true)
    const wrapper = await mountNetwork()
    const slow = deferred()
    api.switchNetworkProfile.mockReturnValueOnce(slow.promise)
    const pending = wrapper.vm.applyProfile('wifi')
    await wrapper.vm.refresh(true)
    slow.resolve({ ok: true, message: 'Wi-Fi first' })
    await pending
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('✅ network.switched')
    expect(wrapper.vm.msg).toBe('Wi-Fi first')
    wrapper.unmount()
  })

  it('a slower earlier read still cannot overwrite a newer one', async () => {
    const wrapper = await mountNetwork()
    const slow = deferred()
    api.getSystemNetwork.mockReturnValueOnce(slow.promise)
    const first = wrapper.vm.refresh(true)
    api.getSystemNetwork.mockResolvedValueOnce({ ...overview(), ts: 'newer' })
    await wrapper.vm.refresh(true)
    slow.resolve({ ...overview(), ts: 'older' })
    await first
    await flushPromises()
    expect(wrapper.vm.data.ts).toBe('newer')
    expect(wrapper.vm.loading).toBe(false)
    wrapper.unmount()
  })
})
