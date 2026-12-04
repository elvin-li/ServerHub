import { asUri, jsonDump } from '../lib/finite.js'
import { DEFAULT_TIMEOUT, json } from './core.js'

const CONTAINER_BATCH_TIMEOUT = 900000
const CONTAINER_EXEC_TIMEOUT = 70000
const IMAGE_PULL_TIMEOUT = 610000
const IMAGE_REMOVE_TIMEOUT = 130000
const VOLUME_REMOVE_TIMEOUT = 70000
const CONTAINER_RUN_TIMEOUT = 190000

export const appleInventory = (type, force = false) =>
  json(`/api/containers/apple/inventory/${asUri(type)}${force ? '?force=true' : ''}`)
export const appleLogs = (name) => json(`/api/containers/apple/logs/${asUri(name)}`)
export const appleAction = (name, action) =>
  json(
    `/api/containers/apple/action/${asUri(name)}/${asUri(action)}`,
    { method: 'POST' },
    action === 'restart' ? 120000 : DEFAULT_TIMEOUT,
  )
export const appleXiaomiHubStatus = (force = false) =>
  json(`/api/containers/apple/xiaomihub${force ? '?force=true' : ''}`)
export const appleXiaomiHubAction = (action) =>
  json(
    `/api/containers/apple/xiaomihub/action/${asUri(action)}`,
    { method: 'POST' },
    action === 'rebuild' ? 320000 : 120000,
  )
export const appleXiaomiHubLogs = (tail = 80) =>
  json(`/api/containers/apple/xiaomihub/logs?tail=${encodeURIComponent(tail)}`)

export const getContainers = (stats = true) =>
  json(`/api/containers?stats=${stats ? 'true' : 'false'}`)
export const containerAction = (name, action) =>
  json(`/api/containers/${asUri(name)}/action`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ action }),
  })
export const batchContainers = (action, names) =>
  json('/api/containers/batch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ action, names }),
  }, CONTAINER_BATCH_TIMEOUT)
export const containersAll = (action) =>
  json('/api/containers/all', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ action }),
  }, CONTAINER_BATCH_TIMEOUT)
export const checkContainerUpdates = () =>
  json('/api/containers/check-updates', { method: 'POST' })
export const updateContainer = (name) =>
  json(`/api/containers/${asUri(name)}/update`, { method: 'POST' })
export const execContainer = (name, command) =>
  json(`/api/containers/${asUri(name)}/exec`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ command }),
  }, CONTAINER_EXEC_TIMEOUT)
export const setRestartPolicy = (name, policy) =>
  json(`/api/containers/${asUri(name)}/restart-policy`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ policy }),
  })
export const inspectContainer = (name) =>
  json(`/api/containers/${asUri(name)}/inspect`)
export const runContainer = (body) =>
  json('/api/containers/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump(body),
  }, CONTAINER_RUN_TIMEOUT)
export const getImages = () => json('/api/images')
export const pullImageApi = (image) =>
  json('/api/images/pull', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ image }),
  }, IMAGE_PULL_TIMEOUT)
export const removeImage = (image, force = false) =>
  json('/api/images/remove', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ image, force }),
  }, IMAGE_REMOVE_TIMEOUT)
export const getVolumes = () => json('/api/volumes')
export const createVolume = (name) =>
  json('/api/volumes/create', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ name }),
  })
export const removeVolume = (name, force = false) =>
  json('/api/volumes/remove', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ name, force }),
  }, VOLUME_REMOVE_TIMEOUT)
export const getNetworks = () => json('/api/networks')
export const createNetwork = (name) =>
  json('/api/networks/create', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ name }),
  })
export const removeNetwork = (name) =>
  json('/api/networks/remove', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ name }),
  })
export const prune = (kind = 'system') =>
  json('/api/prune', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ kind }),
  })

// Compose editor
const COMPOSE_OPERATION_TIMEOUT = 40000
export const getStacks = () => json('/api/stacks')
export const runStack = (id, action = 'update') =>
  json(`/api/stacks/${asUri(id)}/run`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ action }),
  })
export const getStackJob = (jobId) =>
  json(`/api/stacks/jobs/${asUri(jobId)}`)
export const getCompose = (stackId) =>
  json(`/api/compose/${asUri(stackId)}`)
export const putCompose = (stackId, content, check = true) =>
  json(`/api/compose/${asUri(stackId)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ content, check }),
  }, COMPOSE_OPERATION_TIMEOUT)
export const validateCompose = (content, cwd) =>
  json('/api/compose/validate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ content, cwd }),
  }, COMPOSE_OPERATION_TIMEOUT)
export const createCompose = (id, name, content) =>
  json('/api/compose', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ id, name, content }),
  }, COMPOSE_OPERATION_TIMEOUT)

export const getDockerInfo = () => json('/api/docker/info')

export function openContainerLogs(name, { tail = 200, follow = true } = {}) {
  const q = new URLSearchParams({
    tail: String(tail),
    follow: follow ? 'true' : 'false',
  })
  return new EventSource(`/api/containers/${asUri(name)}/logs?${q}`)
}
