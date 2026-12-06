// Tests for the Coolify, Neon, Stripe and Tailscale cards: each is a Hosting and cloud card with
// its logo, a Test that runs its cloud check and the read permission it needs in its steps; the
// Stripe card never asks for the secret key; Coolify's address and Tailscale's client ID are
// optional, so a saved key alone counts as connected.
// Uses: vitest, lib/integrations, lib/integrationTypes. Used by: `pnpm test`.
import { isConnected } from './integrationTypes'
import { INTEGRATIONS } from './integrations'

const card = (id: string) => {
  const found = INTEGRATIONS.find((i) => i.id === id)
  if (!found) throw new Error(`no card ${id}`)
  return found
}
const stepText = (id: string) =>
  card(id)
    .steps.map((s) => `${s.text} ${s.code ?? ''}`)
    .join(' ')

describe('the four new hosting account cards', () => {
  it.each(['coolify', 'neon', 'stripe', 'tailscale'])('%s is a cloud card with a check', (id) => {
    const it_ = card(id)
    expect(it_.group).toBe('cloud')
    expect(it_.logo).not.toBeNull()
    expect(it_.test).toEqual({ kind: 'cloud', provider: id })
    expect(it_.secretKey).toBeTruthy()
  })

  it('names the read permission each key needs', () => {
    expect(stepText('coolify')).toContain('read')
    expect(stepText('stripe')).toContain('Webhook Endpoints')
    expect(stepText('tailscale')).toContain('policy_file:read')
    expect(stepText('tailscale')).not.toMatch(/policy_file(,|$| )/)
  })

  it('Stripe asks for a restricted key and never the secret key', () => {
    const stripe = card('stripe')
    expect(stripe.keyLabel).toBe('Restricted key')
    expect(stripe.placeholder).toMatch(/^rk_/)
    expect(stripe.note).toContain('never the secret key')
  })

  it('counts a saved key as connected without the optional fields', () => {
    const settings = {
      values: {},
      secrets_set: { coolify_token: true, tailscale_token: true },
    } as unknown as Parameters<typeof isConnected>[1]
    expect(isConnected(card('coolify'), settings)).toBe(true)
    expect(isConnected(card('tailscale'), settings)).toBe(true)
    expect(isConnected(card('neon'), settings)).toBe(false)
  })
})
