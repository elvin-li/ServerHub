import { asUri } from '../lib/finite.js'
import { json } from './core.js'

export const getMetricsRange = (range) => json(`/api/metrics?range=${asUri(range)}`)
export const getHost = () => json('/api/system/host')
export const getSensors = (force = false, { light = false } = {}) =>
  json(`/api/system/sensors?force=${force ? 'true' : 'false'}${light ? '&light=true' : ''}`)
export const getListeningPorts = (limit = 40) => json(`/api/tools/ports?limit=${limit}`)
export const getBookmarks = (force = false) =>
  json(`/api/bookmarks?force=${force ? 'true' : 'false'}`)
export const getModules = () => json('/api/modules')
