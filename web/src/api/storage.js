import { asUri, jsonDump } from '../lib/finite.js'
import { json, jsonBody } from './core.js'

// Built-in file manager.
export const getFilesOverview = () => json('/api/files')
export const listFiles = (path = '', rootId = '') => {
  const query = new URLSearchParams()
  if (path) query.set('path', path)
  if (rootId) query.set('root_id', rootId)
  return json(`/api/files/list?${query}`)
}
export const makeDirectory = (path, name, rootId = '') =>
  json('/api/files/mkdir', jsonBody('POST', { path, name, root_id: rootId || null }))
export const renameFile = (path, newName, rootId = '') =>
  json('/api/files/rename', jsonBody('POST', { path, new_name: newName, root_id: rootId || null }))
export const deleteFile = (path, rootId = '') =>
  json('/api/files/delete', jsonBody('POST', { path, root_id: rootId || null }))
export const uploadFile = (formData) =>
  json('/api/files/upload', { method: 'POST', body: formData })
export const ensureFileBrowser = () =>
  json('/api/files/filebrowser/ensure', { method: 'POST' })
export const stopFileBrowser = () =>
  json('/api/files/filebrowser/stop', { method: 'POST' })

// Storage management
export const setDiskPower = (diskId, action, expect) =>
  json(`/api/storage/disks/${asUri(diskId)}/power`, jsonBody('POST', expect ? { action, expect } : { action }))
export const manageStorageDevice = (deviceId, body) =>
  json(`/api/storage/manage/${asUri(deviceId)}`, jsonBody('POST', body))

export const getStorage = (light = false) => json(`/api/storage${light ? '?light=true' : ''}`)
export const getSmartOverview = () => json('/api/smart')
export const startSmartTest = (device, kind = 'short') =>
  json('/api/smart/test', jsonBody('POST', { device, kind }))

// Storage pool (JBOD union)
export const getStoragePool = (force = false) =>
  json(`/api/storage/pool${force ? '?force=true' : ''}`)
export const planStoragePool = (mounts, policy) =>
  json('/api/storage/pool/plan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ mounts, policy }),
  })
export const saveStoragePool = (body) =>
  json('/api/storage/pool/save', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump(body),
  })
export const clearStoragePool = () => json('/api/storage/pool/clear', { method: 'POST' })

const SHARING_ADMIN_TIMEOUT = 180000
export const getShares = () => json('/api/shares')
export const createShare = (body) => json('/api/shares/smb', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: jsonDump(body),
}, SHARING_ADMIN_TIMEOUT)
export const updateShare = (recordName, body) =>
  json(`/api/shares/smb/${asUri(recordName)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump(body),
  }, SHARING_ADMIN_TIMEOUT)
export const removeShare = (recordName) =>
  json(`/api/shares/smb/${asUri(recordName)}?confirm=true`, {
    method: 'DELETE',
  }, SHARING_ADMIN_TIMEOUT)
export const getShareAcl = (path) =>
  json(`/api/shares/acl?path=${asUri(path)}`)
export const setShareAcl = (path, username, level) =>
  json('/api/shares/acl', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ path, username, level }),
  }, SHARING_ADMIN_TIMEOUT)
export const setSystemSharing = (serviceId, enabled) =>
  json(`/api/shares/system/${asUri(serviceId)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ enabled }),
  }, SHARING_ADMIN_TIMEOUT)
export const openSharingSettings = () =>
  json('/api/shares/open-system-settings', { method: 'POST' })

// Backups & rsync
const BACKUP_TIMEOUT = 620000
export const getBackups = () => json('/api/backups')
export const backupPostgres = () =>
  json('/api/backups/postgres', { method: 'POST' }, BACKUP_TIMEOUT)
export const backupImmich = () =>
  json('/api/backups/immich', { method: 'POST' }, BACKUP_TIMEOUT)
export const backupConfigs = () =>
  json('/api/backups/configs', { method: 'POST' }, BACKUP_TIMEOUT)
export const getRsyncBinary = () => json('/api/backups/rsync/binary')
export const rsyncPreview = (body) =>
  json('/api/backups/rsync/preview', jsonBody('POST', body), 130000)
