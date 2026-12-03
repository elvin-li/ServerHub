/**
 * IP mode, interface status and the routes' Flags header go through the
 * dictionary; they used to print `dhcp` / `manual` / `active` / `Flags`
 * verbatim for zh-CN and ja users.
 */
import { describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({ getSystemNetwork: vi.fn() }))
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

describe('Network enum labels', () => {
  it('names IP modes, interface status and the Flags column', async () => {
    api.getSystemNetwork.mockResolvedValue({
      ts: '20:00:00',
      interfaces: [
        { name: 'en0', status: 'active', up: true, ipv4: [], ipv6: [] },
        { name: 'en1', status: 'inactive', up: false, ipv4: [], ipv6: [] },
        { name: 'lo0', status: '', up: true, ipv4: [], ipv6: [] },
      ],
      services: [
        { name: 'Wi-Fi', hardware_port: 'Wi-Fi', device: 'en0', disabled: false, mode: 'manual', ip: '10.0.0.2' },
        { name: 'LAN', hardware_port: 'LAN', device: 'en7', disabled: false, mode: 'dhcp', ip: '' },
      ],
      listening: [],
      routes: [{ destination: 'default', gateway: '10.0.0.1', flags: 'UGScg', interface: 'en0' }],
      default_route: { gateway: '10.0.0.1', interface: 'en0' },
      docker_ports: [{ container: 'web', status: 'Up 3 hours', protocol: 'tcp', host_ip: '0.0.0.0', host_port: 80, container_port: 80 }],
      docker_networks: [],
      interface_addresses: [],
      hardware_ports: [],
      wifi_power: null,
      engine_up: true,
    })
    const w = mount(Network, {
      global: {
        provide: { toast: vi.fn() },
        stubs: { RouterLink: { template: '<a class="router-link-stub"><slot /></a>' } },
      },
    })
    await flushPromises()
    const open = async (label) => {
      await w.findAll('.tabs button').find((b) => b.text() === label).trigger('click')
      await flushPromises()
      return w.text()
    }
    const ip = await open('network.tab_ip')
    expect(ip).toContain('network.ipmode_manual')
    expect(ip).toContain('network.act_dhcp')
    expect(ip).not.toMatch(/\bmanual\b/)
    const ifaces = await open('network.tab_ifaces')
    expect(ifaces).toContain('network.iface_active')
    expect(ifaces).toContain('network.iface_inactive')
    expect(ifaces).toContain('network.iface_up')
    expect(ifaces).not.toMatch(/\b(active|inactive)\b/)
    const routes = await open('network.tab_routes')
    expect(routes).toContain('network.col_flags')
    expect(routes).not.toContain('Flags')
    const docker = await open('network.tab_docker')
    expect(docker).toContain('docker.st_up')
    expect(docker).not.toContain('Up 3 hours')
    w.unmount()
  })
})
