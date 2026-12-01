import { describe, expect, it } from 'vitest'
import { qrSvg } from './qrSvg'

describe('qrSvg', () => {
  it('renders a scalable SVG built from modules, not from the payload', async () => {
    const payload = '<img src=x onerror=alert(1)>'
    const svg = await qrSvg(payload)
    expect(svg.startsWith('<svg')).toBe(true)
    expect(svg).toContain('viewBox')
    expect(svg).not.toContain('onerror')
    expect(svg).not.toContain('<img')
  })

  it('rejects a payload larger than the biggest QR version', async () => {
    await expect(qrSvg('x'.repeat(5000))).rejects.toThrow()
  })
})
