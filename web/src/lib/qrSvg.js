/**
 * Render `text` as an inline QR SVG string.
 *
 * qrcode-generator (~21 kB) is imported on first use instead of at the top of
 * Settings, Account and WireGuard: each of those pages only needs it after the
 * user starts a TOTP enrollment or opens a peer's QR, so a plain visit no longer
 * downloads it. The result is built from encoded modules only (never the payload
 * as markup), which is why the callers may bind it with v-html (see
 * tests/test_security_regressions.py).
 *
 * Throws when the payload exceeds the largest QR version; callers decide
 * whether that means "no code" or "too long".
 */
export async function qrSvg(text) {
  const { default: qrcode } = await import('qrcode-generator')
  const qr = qrcode(0, 'M')
  qr.addData(text)
  qr.make()
  // `scalable: true` emits a viewBox-only SVG; the wrapper in each page
  // constrains it so the whole symbol stays visible and square.
  return qr.createSvgTag({ cellSize: 4, margin: 4, scalable: true })
}
