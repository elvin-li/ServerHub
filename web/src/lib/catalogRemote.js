import { finiteN, recGet } from './finite'

/** One-line outcome of a remote catalog sync ("3 added, 1 updated, ..."). */
export function remoteSummaryLine(t, r) {
  return t('catalog_remote.result_summary', {
    added: finiteN(Array.isArray(r.added) ? r.added.length : r.added, 0),
    updated: finiteN(Array.isArray(r.updated) ? r.updated.length : r.updated, 0),
    unchanged: finiteN(recGet(r, 'unchanged'), 0),
    rejected: finiteN(Array.isArray(r.rejected) ? r.rejected.length : r.rejected, 0),
  })
}
