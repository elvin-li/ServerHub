import { finiteText } from './finite'

/**
 * Display names for the small fixed vocabularies the backend sends as bare
 * tokens (`down`, `problem`, `success`, `dhcp`, …). Pages used to print the
 * token itself, so a zh-CN or ja user saw English in the alert, audit,
 * network and storage tables.
 *
 * The keys are written out in full on purpose: the i18n coverage test reads
 * them straight from this file, so a renamed dictionary entry fails a test
 * instead of showing a raw key path. A token the table does not know is shown
 * verbatim, never as a missing-key path.
 */
const TABLES = {
  alertLevel: {
    ok: 'services.state_ok',
    warn: 'services.state_warn',
    down: 'services.state_down',
    error: 'common.error',
  },
  alertEvent: {
    problem: 'alerts.event_problem',
    resolved: 'alerts.event_resolved',
  },
  auditOutcome: {
    success: 'audit.outcome_success',
    failure: 'audit.outcome_failure',
  },
  ipMode: {
    dhcp: 'network.act_dhcp',
    manual: 'network.ipmode_manual',
    off: 'network.off',
    unknown: 'network.unknown',
  },
  ifaceStatus: {
    active: 'network.iface_active',
    inactive: 'network.iface_inactive',
    up: 'network.iface_up',
    down: 'network.iface_down',
  },
  brewStatus: {
    started: 'brew.st_started',
    stopped: 'brew.st_stopped',
    none: 'brew.st_none',
    error: 'brew.st_error',
    scheduled: 'brew.st_scheduled',
    unknown: 'network.unknown',
  },
  volumeKind: {
    system: 'main_extra.vol_system',
    external: 'main_extra.vol_external',
    orbstack: 'main_extra.vol_orbstack',
    other: 'main_extra.vol_other',
  },
}

/** @param {(key: string) => string} t */
export function enumLabels(t) {
  const label = (table) => (token) => {
    const raw = finiteText(token)
    const key = typeof raw === 'string' && Object.hasOwn(TABLES[table], raw) ? TABLES[table][raw] : ''
    return key ? t(key) : raw
  }
  return {
    alertLevel: label('alertLevel'),
    alertEvent: label('alertEvent'),
    auditOutcome: label('auditOutcome'),
    ipMode: label('ipMode'),
    ifaceStatus: label('ifaceStatus'),
    volumeKind: label('volumeKind'),
    brewStatus: label('brewStatus'),
  }
}
