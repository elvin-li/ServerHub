import { asUri, finiteN, jsonDump } from '../lib/finite.js'
import { json, jsonBody } from './core.js'

// Settings / diagnostics
export const getSystemSettings = () => json('/api/settings/system')
export const getThresholds = () => json('/api/settings/thresholds')
export const setPowerSetting = (key, value) => {
  const n = finiteN(value, null)
  return json('/api/settings/power', jsonBody('POST', { key, value: typeof n === 'number' ? n : 0 }))
}
export const generateDiagnostics = () => json('/api/diagnostics')

// Tools domain
export const getToolsCatalog = () => json('/api/tools/catalog')
export const getSystemDiagnostics = () => json('/api/system/diagnostics')
export const getToolsSyslog = (minutes, level, limit = 100) => {
  const query = new URLSearchParams({
    minutes: String(minutes),
    level,
    limit: String(limit),
  })
  return json(`/api/tools/syslog?${query}`)
}
export const getSystemProcesses = (limit = 40) =>
  json(`/api/system/processes?limit=${limit}`)
export const getDockerDiskUsage = () => json('/api/docker/df')
export const getDockerContainerSizes = () => json('/api/docker/sizes')
export const pruneDocker = (what) =>
  json('/api/tools/docker/prune', jsonBody('POST', { what, confirm: true }))
export const getSystemScheduler = () => json('/api/system/scheduler')
export const getToolsAgents = () => json('/api/tools/agents')
export const getToolsHardware = () => json('/api/tools/hardware')
export const getToolsUpdates = (force = false) =>
  json(force ? '/api/tools/updates?force=true' : '/api/tools/updates')
export const applyServerHubUpdate = (stash = false) =>
  json('/api/tools/updates/apply', jsonBody('POST', { confirm: true, stash: !!stash }))
export const applyBrewUpgrade = () =>
  json('/api/tools/updates/brew', jsonBody('POST', { confirm: true }))
export const getToolsAbout = () => json('/api/tools/about')

export const getMaintenance = () => json('/api/maintenance')
export const runMaintenance = (id) =>
  json(`/api/maintenance/${asUri(id)}/run`, { method: 'POST' })
export const getMaintenanceLog = (id) =>
  json(`/api/maintenance/${asUri(id)}/log`)

export const getLogSources = () => json('/api/logs')
export const getLogTail = (id, lines = 200) =>
  json(`/api/logs/${asUri(id)}?lines=${lines}`)
export const getSettings = () => json('/api/settings')
export const getLauncherStatus = () => json('/api/launcher')
export const openLauncherApp = () => json('/api/launcher/open', { method: 'POST' })
export const setLauncherLogin = (enabled) => json('/api/launcher/login', {
  method: 'PUT',
  headers: { 'Content-Type': 'application/json' },
  body: jsonDump({ enabled }),
})
export const controlPanelService = (action) =>
  json(`/api/launcher/panel/${asUri(action)}`, { method: 'POST' })

// Alerts & notify channels
export const getAlerts = (limit = 50) => json(`/api/alerts?limit=${limit}`)
export const testNotify = () => json('/api/alerts/test', { method: 'POST' })
export const forceAlertCheck = () => json('/api/alerts/check', { method: 'POST' })
export const getNotifyChannels = () => json('/api/alerts/channels')
export const createNotifyChannel = (body) =>
  json('/api/alerts/channels', jsonBody('POST', body))
export const updateNotifyChannel = (id, body) =>
  json(`/api/alerts/channels/${asUri(id)}`, jsonBody('PUT', body))
export const deleteNotifyChannel = (id) =>
  json(`/api/alerts/channels/${asUri(id)}`, { method: 'DELETE' })
export const testNotifyChannel = (id) =>
  json(`/api/alerts/channels/${asUri(id)}/test`, { method: 'POST' })

// UPS / battery power monitoring
export const getUps = (force = false) => json(`/api/ups${force ? '?force=true' : ''}`)
export const putUpsSettings = (body) => json('/api/ups/settings', jsonBody('PUT', body))
export const getUpsShutdownPlan = () => json('/api/ups/shutdown/plan')
export const runUpsShutdownDrill = () => json('/api/ups/shutdown/drill', { method: 'POST' })
export const putUpsHalt = (body) => json('/api/ups/halt', jsonBody('PUT', body))

// OrbStack & UTM VMs
const VM_OPERATION_TIMEOUT = 610000
export const getVms = () => json('/api/vms')
export const createVm = (body) =>
  json('/api/vms/create', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump(body),
  }, VM_OPERATION_TIMEOUT)
export const vmAction = (vmId, body) =>
  json(`/api/vms/${asUri(vmId)}/action`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump(body),
  }, VM_OPERATION_TIMEOUT)
export const createVmConsoleSession = (consoleId) =>
  json(`/api/vms/${asUri(consoleId)}/console/session`, {
    method: 'POST',
  })

export const getTerminal = () => json('/api/terminal')
export const getHealthChecks = () => json('/api/health/checks')
export const getIdentity = () => json('/api/identity')
export const putIdentity = (body) =>
  json('/api/identity', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump(body),
  })

// Power & remote desktop
export const getPower = () => json('/api/system/power')
export const powerAction = (action, confirm = true) =>
  json('/api/system/power/action', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ action, confirm }),
  })
