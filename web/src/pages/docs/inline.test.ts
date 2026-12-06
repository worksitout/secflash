// Tests for the docs inline formatter: code-like words become code parts, issue codes become
// issue parts, plain words (and/or, Node.js, 24/7) stay text, and trailing punctuation stays out.
// Uses: docs/inline, vitest. Used by: vitest.
import { describe, expect, it } from 'vitest'
import { inlineParts } from './inline'

const coded = (t: string) =>
  inlineParts(t)
    .filter((p) => p.kind !== 'text')
    .map((p) => `${p.kind}:${p.text}`)

describe('inlineParts', () => {
  it('marks paths, file names, env vars, snake_case and addresses as code', () => {
    expect(coded('It reads /var/log/auth.log.')).toEqual(['code:/var/log/auth.log'])
    expect(coded('so /mcp?tab=approvals opens it')).toEqual(['code:/mcp?tab=approvals'])
    expect(coded('Run install.sh again; it keeps your .env.')).toEqual([
      'code:install.sh',
      'code:.env',
    ])
    expect(coded('Set HOST_AUDIT_TOKEN= (empty).')).toEqual(['code:HOST_AUDIT_TOKEN='])
    expect(coded('Call get_inventory first, see infra/backup/README.md')).toEqual([
      'code:get_inventory',
      'code:infra/backup/README.md',
    ])
    expect(coded('Issuer: https://login.example.com/<tenant ID>/v2.0, then')).toEqual([
      'code:https://login.example.com/<tenant ID>/v2.0',
    ])
  })

  it('links issue codes', () => {
    expect(coded('See SF-SEC-714, fix soon')).toEqual(['issue:SF-SEC-714'])
  })

  it('leaves ordinary words alone and keeps the text whole', () => {
    const t = 'On and/or off, Node.js and Next.js, open 24/7, TCP/UDP and 80/tcp.'
    expect(coded(t)).toEqual([])
    const parts = inlineParts('Edit /etc/hosts, then reload.')
    expect(parts.map((p) => p.text).join('')).toBe('Edit /etc/hosts, then reload.')
  })
})
