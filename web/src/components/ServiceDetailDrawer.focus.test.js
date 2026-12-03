/**
 * Detail re-reads (1.2 s after each drawer action) hand down a fresh service
 * object. Focus moves into the drawer when it opens or switches to another
 * service, never while the user types in a form and the same service is
 * re-read.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

vi.mock('../i18n', () => ({
  injectI18n: () => ({ t: (key) => key }),
}))

import ServiceDetailDrawer from './ServiceDetailDrawer.vue'

const redis = {
  id: 'redis', name: 'Redis', kind: 'script', state: 'ok',
  actions: ['restart', 'stop', 'detail'],
  can_edit_script: true,
  script_defaults: { name: 'Redis', group: 'Databases', url: '', ports: [6379], start: 'a', stop: 'b' },
}
const mounted = []

function mountDrawer(service) {
  const w = mount(ServiceDetailDrawer, {
    props: { service, canManage: true },
    attachTo: document.body,
    global: { provide: { toast: vi.fn() } },
  })
  mounted.push(w)
  return w
}

afterEach(() => {
  while (mounted.length) mounted.pop().unmount()
  document.body.innerHTML = ''
})

describe('ServiceDetailDrawer focus', () => {
  it('moves focus into the drawer on open and returns it on close', async () => {
    const trigger = document.createElement('button')
    document.body.appendChild(trigger)
    trigger.focus()
    const w = mountDrawer(redis)
    await flushPromises()
    expect(w.find('aside').element.contains(document.activeElement)).toBe(true)
    w.unmount()
    mounted.pop()
    expect(document.activeElement).toBe(trigger)
  })

  it('keeps the caret in a form field across a re-read of the same service', async () => {
    const w = mountDrawer(redis)
    await flushPromises()
    const field = w.find('.script-form input')
    expect(field.exists()).toBe(true)
    field.element.focus()
    await field.setValue('typing')
    expect(document.activeElement).toBe(field.element)

    await w.setProps({ service: { ...redis, state: 'stopped' } })
    await flushPromises()
    expect(document.activeElement).toBe(field.element)
    expect(field.element.value).toBe('typing')
  })

  it('moves focus in again when the drawer switches to another service', async () => {
    const w = mountDrawer(redis)
    await flushPromises()
    const field = w.find('.script-form input')
    field.element.focus()
    await w.setProps({ service: { ...redis, id: 'nginx', name: 'Nginx' } })
    await flushPromises()
    const aside = w.find('aside').element
    expect(aside.contains(document.activeElement)).toBe(true)
    expect(document.activeElement).not.toBe(field.element)
  })

  it('rescues focus that fell out of the drawer during a re-read', async () => {
    const w = mountDrawer(redis)
    await flushPromises()
    document.activeElement.blur()
    expect(document.activeElement).toBe(document.body)
    await w.setProps({ service: { ...redis, state: 'stopped' } })
    await flushPromises()
    expect(w.find('aside').element.contains(document.activeElement)).toBe(true)
  })

  it('returns focus to the original trigger after a re-read and a close', async () => {
    const trigger = document.createElement('button')
    document.body.appendChild(trigger)
    trigger.focus()
    const w = mountDrawer(redis)
    await flushPromises()
    await w.setProps({ service: { ...redis, state: 'stopped' } })
    await flushPromises()
    w.unmount()
    mounted.pop()
    expect(document.activeElement).toBe(trigger)
  })
})
