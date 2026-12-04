import { asUri } from '../lib/finite.js'
import { adminPasswordHeaders } from '../lib/adminPassword.js'
import { json, jsonBody } from './core.js'

// Cloudflare Tunnel operations
export const getCloudflareStatus = () => json('/api/cloudflared/status')
export const startCloudflareLogin = () => json('/api/cloudflared/login', { method: 'POST' })
export const pollCloudflareLogin = () => json('/api/cloudflared/login/poll')
export const createCloudflareTunnel = (name) =>
  json('/api/cloudflared/create', jsonBody('POST', { name }))
export const startCloudflareTunnel = (tunnel) =>
  json('/api/cloudflared/start', jsonBody('POST', { tunnel }))
export const startCloudflareToken = (token, label) =>
  json('/api/cloudflared/start-token', jsonBody('POST', { token, label }))
export const stopCloudflare = () => json('/api/cloudflared/stop', { method: 'POST' })
export const restartCloudflare = () => json('/api/cloudflared/restart', { method: 'POST' })
export const routeCloudflareDns = (tunnel, hostname) =>
  json('/api/cloudflared/route-dns', jsonBody('POST', { tunnel, hostname }))

// Network configuration and diagnostics
export const getSystemNetwork = (force = false) =>
  json(`/api/system/network?force=${force ? 'true' : 'false'}`)
export const runAliasAutoBind = () =>
  json('/api/system/network/alias/auto/run', { method: 'POST' })
export const runNetworkFailover = () =>
  json('/api/system/network/failover/run', { method: 'POST' })
export const updateAliasAuto = (body) =>
  json('/api/system/network/alias/auto', jsonBody('PUT', body))
export const switchNetworkProfile = (profile) =>
  json('/api/system/network/profile', jsonBody('POST', { profile }))
export const setNetworkServiceOrder = (services) =>
  json('/api/system/network/order', jsonBody('POST', { services }))
export const setNetworkServiceEnabled = (name, enabled) =>
  json(`/api/system/network/services/${asUri(name)}/enabled`, jsonBody('POST', { enabled }))
export const addNetworkAlias = (body) =>
  json('/api/system/network/alias/add', jsonBody('POST', body))
export const removeNetworkAlias = (body) =>
  json('/api/system/network/alias/remove', jsonBody('POST', body))
export const setNetworkDhcp = (name) =>
  json(`/api/system/network/services/${asUri(name)}/dhcp`, { method: 'POST' })
export const setNetworkManual = (name, body) =>
  json(`/api/system/network/services/${asUri(name)}/manual`, jsonBody('POST', body))
export const setNetworkDns = (name, servers) =>
  json(`/api/system/network/services/${asUri(name)}/dns`, jsonBody('POST', { servers }))
export const setWifiPower = (state) =>
  json(`/api/system/network/wifi/${asUri(state)}`, { method: 'POST' })
export const lookupNetworkDns = (host) =>
  json(`/api/system/network/dns-lookup?host=${asUri(host)}`)
export const setContainerPorts = (container, ports) =>
  json(`/api/system/network/docker/ports/${asUri(container)}`, jsonBody('POST', { ports }))
export const connectContainerNetwork = (mode, network, container, force = false) =>
  json(`/api/system/network/docker/${mode === 'disconnect' ? 'disconnect' : 'connect'}`, jsonBody('POST', {
    network,
    container,
    force: mode === 'disconnect' && force,
  }))

export const pingHost = (host, count = 3) =>
  json('/api/tools/net/ping', jsonBody('POST', { host, count }))
export const lookupDns = (name) =>
  json('/api/tools/net/dns', jsonBody('POST', { name }))
export const flushDns = () => json('/api/tools/net/flush-dns', { method: 'POST' })

// Nginx gateway & Sites
const NGINX_RELOAD_TIMEOUT = 70000
export const getNginx = () => json('/api/nginx')
export const testNginx = () => json('/api/nginx/test', { method: 'POST' })
export const reloadNginx = () =>
  json('/api/nginx/reload', { method: 'POST' }, NGINX_RELOAD_TIMEOUT)

export const getSites = (force = false) => json(`/api/sites${force ? '?force=true' : ''}`, undefined, 20000)
export const getSiteConfig = (id) => json(`/api/sites/${asUri(id)}/config`)

// WireGuard
const WG_ACTION_TIMEOUT = 190000
const WG_CONTROL_TIMEOUT = 200000

export const getWireguard = (force = false) =>
  json(`/api/wireguard?force=${force ? 'true' : 'false'}`, { headers: adminPasswordHeaders() })
export const getWireguardReadiness = () =>
  json('/api/wireguard/readiness', { headers: adminPasswordHeaders() })
export const getWireguardSettings = () => json('/api/wireguard/settings')
export const putWireguardSettings = (body) =>
  json('/api/wireguard/settings', jsonBody('PUT', body))
export const getWireguardNextIp = () => json('/api/wireguard/next-ip')
export const getWireguardConf = (reveal = false) =>
  json(`/api/wireguard/conf?reveal=${reveal ? 'true' : 'false'}`)
export const addWireguardPeer = (body) =>
  json('/api/wireguard/peers', jsonBody('POST', body), WG_ACTION_TIMEOUT)
export const batchAddWireguardPeers = (body) =>
  json('/api/wireguard/peers/batch', jsonBody('POST', body), WG_CONTROL_TIMEOUT)
export const deleteWireguardPeer = (pubkey) =>
  json('/api/wireguard/peers/delete', jsonBody('POST', { pubkey, confirm: true }), WG_ACTION_TIMEOUT)
export const importWireguardPeer = (body) =>
  json('/api/wireguard/peers/import', jsonBody('POST', body), WG_ACTION_TIMEOUT)
export const setWireguardPsk = (pubkey, op) =>
  json('/api/wireguard/peers/psk', jsonBody('POST', { pubkey, op }), WG_ACTION_TIMEOUT)
export const getWireguardPeerConfig = (pubkey, format = 'wg') =>
  json(`/api/wireguard/peers/config?pubkey=${asUri(pubkey)}&format=${asUri(format)}`)
export const controlWireguardInterface = (action) =>
  json('/api/wireguard/interface', jsonBody('POST', { action }), WG_CONTROL_TIMEOUT)
export const syncWireguard = () =>
  json('/api/wireguard/sync', { method: 'POST' }, WG_ACTION_TIMEOUT)
export const pingWireguardPeers = () =>
  json('/api/wireguard/ping', { method: 'POST' }, WG_CONTROL_TIMEOUT)
export const setWireguardForwarding = (enabled) =>
  json('/api/wireguard/forwarding', jsonBody('POST', { enabled }), WG_CONTROL_TIMEOUT)
export const remediateWireguard = (target, enabled = true) =>
  json('/api/wireguard/remediate', jsonBody('POST', { target, enabled }), WG_CONTROL_TIMEOUT)
export const wireguardPeerDownloadUrl = (pubkey, format = 'wg') =>
  `/api/wireguard/peers/download?pubkey=${asUri(pubkey)}&format=${asUri(format)}`
