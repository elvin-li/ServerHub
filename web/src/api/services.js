import { asRecord, asUri, jsonDump } from '../lib/finite.js'
import { json, jsonBody } from './core.js'

export const doAction = async (target, action) => {
  try {
    const result = asRecord(await json('/api/action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: jsonDump({ target, action }),
    }))
    return { ...result, ok: result.ok !== false, status: 200 }
  } catch (error) {
    if (error.status) {
      return {
        ...(asRecord(error.body)),
        ok: false,
        message: error.message,
        status: error.status,
      }
    }
    throw error
  }
}

// Enriched service management
export const getServices = (force = false) =>
  json(`/api/services${force ? '?force=true' : ''}`)
export const getServiceDetail = (id) =>
  json(`/api/services/${asUri(id)}/detail`)
export const getServiceLogs = (id, lines = 200) =>
  json(`/api/services/${asUri(id)}/logs?lines=${lines}`)
export const bulkServiceAction = (ids, action) =>
  json('/api/services/bulk-action', jsonBody('POST', { ids, action }))
export const updateServiceOverride = (id, body) =>
  json(`/api/services/${asUri(id)}/override`, jsonBody('PUT', body))
export const updateServicePolicy = (id, body) =>
  json(`/api/services/${asUri(id)}/policy`, jsonBody('PUT', body))
export const reconcileServices = (body) =>
  json('/api/services/reconcile', jsonBody('POST', body))
export const setServiceHidden = (id, hide = true) =>
  json(`/api/services/${asUri(id)}/hide`, jsonBody('POST', { hide }))
export const adoptService = (id, body = {}) =>
  json(`/api/services/${asUri(id)}/adopt`, jsonBody('POST', body))
export const updateServiceScript = (id, body) =>
  json(`/api/services/${asUri(id)}/script`, jsonBody('PUT', body))
export const serviceProbeAction = (id, body) =>
  json(`/api/services/${asUri(id)}/probe-action`, jsonBody('POST', body))
export const forgetServiceScript = (id) =>
  json(`/api/services/${asUri(id)}/script`, { method: 'DELETE' })
export const getServiceSignatures = () => json('/api/services/signatures')
export const upsertServiceSignature = (body) =>
  json('/api/services/signatures', jsonBody('PUT', body))
export const forgetServiceSignature = (slug) =>
  json(`/api/services/signatures/${asUri(slug)}`, { method: 'DELETE' })
export const getGroupRules = () => json('/api/services/group-rules')
export const saveGroupRules = (body) =>
  json('/api/services/group-rules', jsonBody('PUT', body))
export const deleteGroupRule = (id) =>
  json(`/api/services/group-rules/${asUri(id)}`, { method: 'DELETE' })

// Launch-agent uninstall
export const getServiceUninstallPreview = (sid) =>
  json(`/api/services/${asUri(sid)}/uninstall/preview`)
export const uninstallService = (sid, { remove_data = false } = {}) =>
  json(`/api/services/${asUri(sid)}/uninstall`, jsonBody('POST', { remove_data }))

// Panel scheduler & launchd timers
export const getScheduler = () => json('/api/scheduler')
export const getSchedulerJobs = () => json('/api/scheduler/jobs')
export const createSchedulerJob = (body) =>
  json('/api/scheduler/jobs', jsonBody('POST', body))
export const updateSchedulerJob = (id, body) =>
  json(`/api/scheduler/jobs/${asUri(id)}`, jsonBody('PUT', body))
export const deleteSchedulerJob = (id) =>
  json(`/api/scheduler/jobs/${asUri(id)}`, { method: 'DELETE' })
export const enableSchedulerJob = (id, enabled) =>
  json(`/api/scheduler/jobs/${asUri(id)}/enable`, jsonBody('POST', { enabled }))
export const runSchedulerJobNow = (id) =>
  json(`/api/scheduler/jobs/${asUri(id)}/run-now`, { method: 'POST' })
export const getSchedulerJobRuns = (id, limit = 20) =>
  json(`/api/scheduler/jobs/${asUri(id)}/runs?limit=${limit}`)
