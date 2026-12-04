import { asArray, asUri, jsonDump } from '../lib/finite.js'
import { json } from './core.js'

export const getAuthStatus = () => json('/api/auth/status')
export const getSetupToken = () => json('/api/auth/setup-token')
export const setupAuth = (username, password, setupToken) => json('/api/auth/setup', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: jsonDump({ username, password, setup_token: setupToken }),
})
export const loginAuth = (username, password) => json('/api/auth/login', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: jsonDump({ username, password }),
})
export const changeAuthPassword = (username, currentPassword, newPassword) =>
  json('/api/auth/change-password', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: jsonDump({
      username,
      current_password: currentPassword,
      new_password: newPassword,
    }),
  })

// ── two-factor (TOTP) ────────────────────────────────────────────────────────
export const verifyTotpLogin = (pending, code) => json('/api/auth/totp/verify', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: jsonDump({ pending, code }),
})
export const getTotpStatus = () => json('/api/auth/totp')
export const enrollTotp = () => json('/api/auth/totp/enroll', { method: 'POST' })
export const confirmTotp = (code) => json('/api/auth/totp/confirm', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: jsonDump({ code }),
})
export const disableTotp = (code) => json('/api/auth/totp/disable', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: jsonDump({ code }),
})
export const regenerateTotpRecovery = (code) => json('/api/auth/totp/recovery', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: jsonDump({ code }),
})
export const adminDisableTotp = (username) => json('/api/auth/totp/admin-disable', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: jsonDump({ username }),
})

// ── API keys (admin browser session only; see hub/routers/api_keys_api.py) ──
export const listApiKeys = () => json('/api/api-keys')
export const createApiKey = ({ name, role, expiresDays }) => json('/api/api-keys', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: jsonDump({
    name,
    role,
    ...(expiresDays ? { expires_days: expiresDays } : {}),
  }),
})
export const revokeApiKey = (id) => json(`/api/api-keys/${asUri(id)}`, {
  method: 'DELETE',
})

// ── panel accounts (admin browser session only; hub/routers/accounts_api.py) ─
export const listPanelAccounts = () => json('/api/auth/accounts')
export const createPanelAccount = ({ username, password, resources }) =>
  json('/api/auth/accounts', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ username, password, resources: asArray(resources) }),
  })
export const setPanelAccountResources = (username, resources) =>
  json(`/api/auth/accounts/${asUri(username)}/resources`, {
    method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ resources: asArray(resources) }),
  })
export const resetPanelAccountPassword = (username, newPassword) =>
  json(`/api/auth/accounts/${asUri(username)}/password`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: jsonDump({ new_password: newPassword }),
  })
export const deletePanelAccount = (username) =>
  json(`/api/auth/accounts/${asUri(username)}`, { method: 'DELETE' })

export const getUsers = () => json('/api/users')
// Read-only: there is deliberately no writer or clear endpoint for the audit
// trail, so this module exposes only the reader.
export const getAuthAudit = (limit = 100) => json(`/api/audit/auth?limit=${limit}`)
