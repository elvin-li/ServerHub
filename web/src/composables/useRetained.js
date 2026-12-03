import { inject } from 'vue'

/**
 * State a Settings card keeps while its tab is not showing.
 *
 * The cards of the panel and notify tabs are async components that the page
 * mounts only while their tab is open. Before they were split out their data
 * lived in Settings.vue, so a one-time recovery code or API key, a half-typed
 * form, and the last UPS reading all survived a trip to another tab. Settings.vue
 * provides one Map as `settingsRetained`; a card asks for its data refs by key and
 * gets the same objects back each time it mounts. Busy flags and request counters
 * stay per-instance on purpose: a request that was in flight when the card unmounted
 * can no longer clear them.
 *
 * Outside Settings (no Map provided) it just builds fresh state.
 */
export function useRetained(key, make) {
  const store = inject('settingsRetained', null)
  if (!store) return make()
  if (!store.has(key)) store.set(key, make())
  return store.get(key)
}

/**
 * Whether a card's write reply may still land: while the Settings page is open
 * (`settingsPageAlive`), even if a tab switch unmounted the card, since the data
 * it writes is retained. Outside Settings it falls back to the card's own flag.
 */
export function useSettingsAlive(cardAlive) {
  const pageAlive = inject('settingsPageAlive', null)
  return () => (pageAlive ? pageAlive() : cardAlive())
}
