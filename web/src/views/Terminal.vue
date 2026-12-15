<template>
  <div>
    <div class="page-title">
      <h1>{{ t('terminal.title') }}</h1>
      <span class="meta">{{ t('terminal.meta') }}</span>
    </div>

    <div class="card launcher">
      <div class="toolbar terminal-picker">
        <label class="tsel">
          <span>{{ t('terminal.target') }}</span>
          <select v-model="target" :disabled="connected">
            <option value="host">{{ t('terminal.target_host') }}</option>
            <option value="container">{{ t('terminal.target_container') }}</option>
          </select>
        </label>

        <label v-if="target === 'container'" class="tsel">
          <span>{{ t('terminal.container') }}</span>
          <select v-if="asArray(containers).length" v-model="container" :disabled="connected">
            <option v-for="c in asArray(containers)" :key="finiteText(recGet(c, 'id'))" :value="recGet(c, 'id')">{{ finiteText(recGet(c, 'label'), '') || finiteText(recGet(c, 'id')) }}</option>
          </select>
          <input v-else v-model="container" type="text" :disabled="connected" :placeholder="t('terminal.container_ph')"  :aria-label="t('terminal.container_ph')"/>
          <!-- Only when discovery actually failed. An empty list with no error is
               simply "no running containers" and needs no explanation.
               role=alert: this is the only surface the failure reaches (no toast,
               no banner), so without it the line appeared silently for AT. -->
          <span v-if="containerListError" class="sub" style="color:var(--warn-text)" role="alert">{{ finiteText(containerListError) }}</span>
        </label>

        <label v-if="target === 'container'" class="tsel">
          <span>{{ t('terminal.shell') }}</span>
          <select v-model="shell" :disabled="connected">
            <option value="/bin/sh">/bin/sh</option>
            <option value="/bin/bash">/bin/bash</option>
            <option value="/bin/ash">/bin/ash</option>
          </select>
        </label>

        <button class="primary" type="button" :disabled="opening || !canOpen" @click="openTerminal">
          {{ opening ? t('terminal.running') : t('terminal.run') }}
        </button>
      </div>

      <!-- A failed status read leaves `status` null, which keeps the host Run
           button disabled — without this banner the only stated reason was a
           toast that faded in four seconds, leaving a dead control with no
           explanation and no retry. -->
      <LoadFailure v-if="statusError" :detail="statusError" :retry="load" />
      <div v-if="target === 'host' && status && !recGet(status, 'host_enabled')" class="locked">
        <strong>{{ t('terminal.host_locked_title') }}</strong>
        <p>{{ t('terminal.host_locked_body') }}</p>
        <router-link class="btn tiny primary" to="/settings">{{ t('terminal.host_locked_cta') }}</router-link>
      </div>
      <p v-else class="hint">⚠ {{ t('terminal.danger_hint') }}</p>
    </div>

    <Teleport to="body">
      <div v-if="dialogOpen" class="terminal-backdrop" role="presentation" @mousedown.self="closeTerminal">
        <section
          ref="terminalPanel"
          class="terminal-dialog"
          role="dialog"
          aria-modal="true"
          :aria-label="t('terminal.title')"
          tabindex="-1"
        >
          <header class="terminal-head">
            <div class="terminal-title">
              <span class="status-dot" :class="{ live: connected }" aria-hidden="true"></span>
              <!-- role=status: the dot's colour is the only connected/disconnected
                   cue and the transition was silent for a screen reader — the VNC
                   console's aria-live status-label pattern, kept sr-only here so
                   the compact terminal header stays unchanged visually. -->
              <span class="sr-only" role="status">{{ connected ? t('terminal.a11y_connected') : t('terminal.a11y_disconnected') }}</span>
              <strong>{{ finiteText(targetLabel) }}</strong>
              <span v-if="sessionId" class="session-id">{{ finiteText(sessionId) }}</span>
            </div>
            <div class="terminal-actions">
              <button class="tiny terminal-action" type="button" @click="clearTerminal">{{ t('terminal.clear') }}</button>
              <button class="tiny terminal-action close-action" type="button" @click="closeTerminal" :aria-label="t('common.close')">×</button>
            </div>
          </header>
          <div ref="terminalEl" class="xterm-host" :aria-label="t('terminal.a11y_output')"></div>
          <footer class="terminal-foot">
            <span>{{ connected ? finiteText(targetLabel) : t('terminal.cancel') }}</span>
            <span>{{ t('terminal.keys_hint') }}</span>
          </footer>
        </section>
      </div>
    </Teleport>
  </div>
</template>

<script setup>
import { computed, inject, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { getContainers, getTerminal } from '../api/client'
import { injectI18n } from '../i18n'
import { asArray, asRecord, finiteText, jsonDump, jsonLoad, recGet } from '../lib/finite'
import { useDismissable } from '../composables/useDismissable'
import LoadFailure from '../components/LoadFailure.vue'

const toast = inject('toast')
const { t } = injectI18n()

const status = ref(null)
// Latched when the terminal-status read fails: `status` stays null in that case,
// which disables the host Run button, and the banner is what says why.
const statusError = ref('')
const target = ref('host')
const container = ref('')
const shell = ref('/bin/sh')
const containers = ref([])
// Set when container discovery fails, so the empty picker explains itself instead
// of looking like "you have no containers".
const containerListError = ref('')
const dialogOpen = ref(false)
const opening = ref(false)
const connected = ref(false)
const terminalEl = ref(null)
const terminalPanel = ref(null)
const sessionId = ref('')

let term = null
let fitAddon = null
let socket = null
let resizeObserver = null
let fitRaf = 0
let lastCols = 0
let lastRows = 0
let intentionalClose = false
let connectTimer = null
let pageAlive = true
// Bumped by every open and by closeTerminal(), so an open that was still waiting
// for the xterm chunk when the dialog was closed (or reopened) abandons itself.
let openGeneration = 0
let loadGeneration = 0

function clearConnectTimer() {
  if (connectTimer) clearTimeout(connectTimer)
  connectTimer = null
}

const canOpen = computed(() => {
  if (target.value === 'host') return !!recGet(status.value, 'host_enabled')
  return !!container.value
})
const targetLabel = computed(() => {
  if (target.value === 'host') return t('terminal.target_host')
  const item = asRecord(asArray(containers.value).map((c) => asRecord(c)).find((c) => recGet(c, 'id') === container.value))
  return finiteText(recGet(item, 'label'), '') || finiteText(container.value, '') || t('terminal.target_container')
})

watch(container, (id) => {
  if (!pageAlive) return
  const item = asRecord(asArray(containers.value).map((c) => asRecord(c)).find((c) => recGet(c, 'id') === id))
  if (item.shell) shell.value = item.shell
})

async function load() {
  const generation = ++loadGeneration
  const [termRes, contRes] = await Promise.allSettled([getTerminal(), getContainers(false)])
  if (!pageAlive || generation !== loadGeneration) return
  if (termRes.status === 'fulfilled') {
    status.value = asRecord(termRes.value)
    statusError.value = ''
  } else {
    const error = termRes.reason
    statusError.value = finiteText(error?.message || String(error), '')
    toast?.('❌ ' + finiteText(error?.message || String(error)))
  }
  if (contRes.status === 'fulfilled') {
    const response = asRecord(contRes.value)
    containers.value = asArray(recGet(response, 'containers'))
      .map((c) => asRecord(c))
      .filter((c) => recGet(c, 'state') === 'ok' || finiteText(recGet(c, 'status'), '').startsWith('Up'))
      .map((c) => asRecord({
        id: c.raw_name || c.id || c.name,
        label: c.name || c.raw_name,
        shell: c.shell || '/bin/sh',
      }))
      .filter((c) => recGet(c, 'id'))
    if (!container.value && asArray(containers.value).length) container.value = recGet(asArray(containers.value)[0], 'id')
    containerListError.value = ''
  } else {
    // Container discovery is optional -- the template falls back to a free-text
    // container field -- but say why the picker is empty rather than leaving the
    // operator to guess whether Docker is down or they have no containers.
    const error = contRes.reason
    containerListError.value = error?.message || String(error)
  }
}

function socketUrl() {
  const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const query = new URLSearchParams({
    target: target.value,
    cols: String(term?.cols || 100),
    rows: String(term?.rows || 30),
  })
  if (target.value === 'container') {
    query.set('container', container.value)
    query.set('shell', shell.value)
  }
  return `${scheme}//${window.location.host}/api/terminal/ws?${query}`
}

async function openTerminal() {
  if (!canOpen.value || opening.value) return
  opening.value = true
  intentionalClose = false
  dialogOpen.value = true
  const generation = ++openGeneration
  let localTerm = null
  let localFit = null
  try {
    await nextTick()
    if (!pageAlive || !dialogOpen.value) return
    if (generation !== openGeneration) return

    // xterm is ~290 kB and only needed once a session is actually opened, so the
    // page itself (target picker, status) paints without it.
    const [{ Terminal: XTerm }, { FitAddon }] = await Promise.all([
      import('@xterm/xterm'),
      import('@xterm/addon-fit'),
      import('@xterm/xterm/css/xterm.css'),
    ])
    if (!pageAlive || !dialogOpen.value || generation !== openGeneration) return

    localTerm = new XTerm({
      cursorBlink: true,
      cursorStyle: 'block',
      convertEol: true,
      fontFamily: 'SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
      fontSize: 13,
      lineHeight: 1.18,
      scrollback: 5000,
      allowProposedApi: false,
      theme: {
        background: '#0b0d10',
        foreground: '#e8eaed',
        cursor: '#f28c28',
        selectionBackground: '#31506f',
        black: '#111318',
        red: '#ff6b6b',
        green: '#69db7c',
        yellow: '#ffd43b',
        blue: '#74c0fc',
        magenta: '#da77f2',
        cyan: '#66d9e8',
        white: '#f1f3f5',
      },
    })
    localFit = new FitAddon()
    localTerm.loadAddon(localFit)
    localTerm.open(terminalEl.value)
    localFit.fit()
    localTerm.writeln(`\x1b[90mServerHub · ${t('terminal.connecting')}\x1b[0m`)
    // useDismissable focuses the first chrome control one microtask after open.
    await Promise.resolve()
    if (!pageAlive || !dialogOpen.value || generation !== openGeneration) {
      localTerm.dispose()
      localTerm = null
      localFit = null
      return
    }
    term = localTerm
    fitAddon = localFit
    localTerm = null
    localFit = null
    lastCols = 0
    lastRows = 0
    fitTerminal()
    term.focus()

    socket = new WebSocket(socketUrl())
    socket.binaryType = 'arraybuffer'
    term.onData(data => {
      if (socket?.readyState === WebSocket.OPEN) {
        socket.send(jsonDump({ type: 'input', data }))
      }
    })
    socket.addEventListener('message', onSocketMessage)
    socket.addEventListener('close', onSocketClose)
    socket.addEventListener('error', onSocketError)
    clearConnectTimer()
    connectTimer = setTimeout(() => {
      if (!pageAlive || !opening.value) return
      opening.value = false
      term?.writeln(`\r\n\x1b[31m${t('terminal.ws_timeout')}\x1b[0m`)
      if (socket && socket.readyState < WebSocket.CLOSING) socket.close(4000, 'terminal handshake timeout')
    }, 10000)

    resizeObserver = new ResizeObserver(() => {
      if (fitRaf) return
      fitRaf = requestAnimationFrame(() => {
        fitRaf = 0
        fitTerminal()
      })
    })
    resizeObserver.observe(terminalEl.value)
  } catch (error) {
    localTerm?.dispose()
    clearConnectTimer()
    resizeObserver?.disconnect()
    resizeObserver = null
    if (socket && socket.readyState < WebSocket.CLOSING) {
      socket.removeEventListener('close', onSocketClose)
      socket.removeEventListener('message', onSocketMessage)
      socket.removeEventListener('error', onSocketError)
      socket.close(4000, 'terminal open failed')
    }
    socket = null
    if (!pageAlive || generation !== openGeneration) return
    opening.value = false
    if (!term) {
      // The xterm chunk itself failed to load: there is no terminal to write the
      // error into, so say it and close the empty dialog.
      toast?.('❌ ' + finiteText(error?.message || String(error), ''))
      closeTerminal()
      return
    }
    try {
      term?.writeln(`\r\n\x1b[31m${error?.message || error}\x1b[0m`)
    } catch {
      closeTerminal()
    }
  }
}

// closeTerminal() starts the closing handshake but the old socket's 'close'
// (and any last output) is delivered later; after a quick reopen those events
// marked the new session disconnected, cleared its handshake timer and wrote
// into the new terminal. Only the current socket may touch the dialog.
function isStale(event) {
  return !!event?.target && event.target !== socket
}

function onSocketMessage(event) {
  if (!pageAlive || isStale(event)) return
  if (typeof event.data !== 'string') {
    term?.write(new Uint8Array(event.data))
    return
  }
  try {
    const message = asRecord(jsonLoad(event.data))
    if (message.type === 'ready') {
      clearConnectTimer()
      connected.value = true
      opening.value = false
      sessionId.value = finiteText(recGet(message, 'session'), '')
      term?.write('\r\x1b[2K')
      lastCols = 0
    lastRows = 0
    fitTerminal()
      term?.focus()
    } else if (message.type === 'error') {
      clearConnectTimer()
      opening.value = false
      const code = message.code || ''
      const key = `err.${code}`
      const localized = code ? t(key) : t('terminal.error_generic')
      term?.writeln(`\r\n\x1b[31m${localized === key ? code : localized}\x1b[0m`)
    }
  } catch {
    term?.write(event.data)
  }
}

function onSocketClose(event) {
  if (isStale(event)) return
  clearConnectTimer()
  if (!pageAlive) return
  connected.value = false
  opening.value = false
  sessionId.value = ''
  if (!intentionalClose) term?.writeln(`\r\n\x1b[90m[${t('terminal.disconnected')}]\x1b[0m`)
}

function fitTerminal() {
  if (!term || !fitAddon || !terminalEl.value) return
  try {
    fitAddon.fit()
    if (socket?.readyState === WebSocket.OPEN && (term.cols !== lastCols || term.rows !== lastRows)) {
      lastCols = term.cols
      lastRows = term.rows
      socket.send(jsonDump({ type: 'resize', cols: term.cols, rows: term.rows }))
    }
  } catch {
    // The dialog may be closing while ResizeObserver delivers its final event.
  }
}

function onSocketError(event) {
  if (!pageAlive || isStale(event)) return
  clearConnectTimer()
  opening.value = false
  term?.writeln(`\r\n\x1b[31m${t('terminal.ws_failed')}\x1b[0m`)
}

function clearTerminal() {
  term?.clear()
  term?.focus()
}

function closeTerminal() {
  openGeneration += 1
  intentionalClose = true
  clearConnectTimer()
  if (fitRaf) cancelAnimationFrame(fitRaf)
  fitRaf = 0
  lastCols = 0
  lastRows = 0
  resizeObserver?.disconnect()
  resizeObserver = null
  if (socket) {
    socket.removeEventListener('message', onSocketMessage)
    socket.removeEventListener('close', onSocketClose)
    socket.removeEventListener('error', onSocketError)
    if (socket.readyState < WebSocket.CLOSING) socket.close(1000, 'operator closed terminal')
  }
  socket = null
  term?.dispose()
  term = null
  fitAddon = null
  dialogOpen.value = false
  connected.value = false
  opening.value = false
  sessionId.value = ''
}

useDismissable(dialogOpen, closeTerminal, terminalPanel)

onMounted(() => {
  pageAlive = true
  load()
})
onBeforeUnmount(() => {
  pageAlive = false
  closeTerminal()
})
</script>

<style scoped>
.launcher { padding: 14px; }
.terminal-picker { align-items: end; }
.tsel { display: flex; flex-direction: column; align-items: flex-start; gap: 5px; color: var(--sub); font-size: 11px; font-weight: 700; }
.tsel select, .tsel input { min-width: 150px; font-size: 12px; padding: 6px 8px; }
.locked { border-left: 3px solid var(--warn, #e5a000); padding: 8px 12px; margin-top: 12px; }
.locked p { color: var(--sub); font-size: 12px; line-height: 1.5; margin: 6px 0 10px; max-width: 68ch; }
.hint { color: var(--sub); font-size: 11px; margin: 10px 0 0; }

.terminal-backdrop {
  position: fixed; inset: 0; z-index: 1000;
  display: grid; place-items: center;
  padding: clamp(8px, 2vw, 24px);
  background: rgba(0, 0, 0, .72);
  backdrop-filter: blur(3px);
}
.terminal-dialog {
  width: min(1180px, 100%); height: min(760px, 92dvh);
  display: grid; grid-template-rows: auto minmax(0, 1fr) auto;
  overflow: hidden;
  border: 1px solid #333942; border-radius: 9px;
  background: #0b0d10; color: #e8eaed;
  box-shadow: 0 24px 80px rgba(0, 0, 0, .65);
}
.terminal-head {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  min-height: 44px; padding: 7px 10px 7px 14px;
  border-bottom: 1px solid #2a2f37; background: #171a1f;
}
.terminal-title, .terminal-actions { display: flex; align-items: center; gap: 9px; min-width: 0; }
.terminal-title strong { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 13px; }
.status-dot { width: 8px; height: 8px; flex: 0 0 auto; border-radius: 50%; background: #868e96; box-shadow: 0 0 0 3px rgba(134, 142, 150, .13); }
.status-dot.live { background: #51cf66; box-shadow: 0 0 0 3px rgba(81, 207, 102, .13); }
.session-id { color: #777f89; font: 10px SFMono-Regular, Menlo, monospace; }
.terminal-action { border-color: #3a414b; background: #252a31; color: #e8eaed; }
.close-action { width: 30px; height: 30px; padding: 0; font-size: 21px; line-height: 1; }
.xterm-host { min-width: 0; min-height: 0; padding: 10px 8px 6px 12px; background: #0b0d10; overflow: hidden; }
.xterm-host :deep(.xterm) { height: 100%; }
.terminal-foot {
  display: flex; justify-content: space-between; gap: 12px;
  min-height: 28px; padding: 6px 12px;
  border-top: 1px solid #242932; background: #12151a;
  color: #7e8792; font-size: 10px;
}

@media (max-width: 640px) {
  .terminal-picker { align-items: stretch; }
  .terminal-picker > * { width: 100%; }
  .tsel select, .tsel input { width: 100%; min-width: 0; font-size: 16px; }
  .terminal-backdrop { padding: 0; }
  .terminal-dialog { width: 100%; height: 100dvh; border: 0; border-radius: 0; }
  .terminal-head { padding-top: max(7px, env(safe-area-inset-top)); }
  .session-id, .terminal-foot span:last-child { display: none; }
  .xterm-host { padding: 8px 4px 4px 8px; }
  .terminal-foot { padding-bottom: max(6px, env(safe-area-inset-bottom)); }
}
</style>
