// Tests for the Matrix, Google Chat, Plane and Asana cards: each is in the pop-up's list with its
// logo, group and test, counts as connected only with its key and every required field, and is
// named in delivery summaries, the channel rules, the tracker picker and the tracker link.
// Uses: lib (integrations, integrationTypes, alertDelivery, channelRules), IssueTrackerBlock,
// TrackerIssueLink, Testing Library. Used by: vitest.
import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { App } from '@/api/types'
import { TrackerIssueLink } from '@/components/TrackerIssueLink'
import { savedTracker } from '@/pages/app/IssueTrackerBlock'
import { deliveryText } from './alertDelivery'
import { CHANNEL_NAMES } from './channelRules'
import { INTEGRATIONS } from './integrations'
import { isConnected } from './integrationTypes'

const card = (id: string) => INTEGRATIONS.find((it) => it.id === id)!

describe('chat and tracker cards', () => {
  it('lists the four cards with their logo, group and test', () => {
    expect(card('matrix')).toMatchObject({
      group: 'chat',
      secretKey: 'matrix_access_token',
      test: { kind: 'alert', channel: 'matrix' },
    })
    expect(card('googlechat')).toMatchObject({
      group: 'chat',
      secretKey: 'googlechat_webhook_url',
      test: { kind: 'alert', channel: 'googlechat' },
    })
    expect(card('plane')).toMatchObject({ group: 'tracking', test: { kind: 'plane' } })
    expect(card('asana')).toMatchObject({ group: 'tracking', test: { kind: 'asana' } })
    for (const id of ['matrix', 'googlechat', 'plane', 'asana'])
      expect(card(id).logo?.slug).toBe(id)
  })

  it('counts Matrix as connected only with the token, the homeserver and the room', () => {
    const secrets_set = { matrix_access_token: true }
    const values = { matrix_homeserver: 'https://matrix-client.matrix.org', matrix_room_id: '' }
    expect(isConnected(card('matrix'), { secrets_set, values })).toBe(false)
    expect(
      isConnected(card('matrix'), { secrets_set, values: { ...values, matrix_room_id: '!a:b' } }),
    ).toBe(true)
  })

  it('needs no address for Plane Cloud, and the project for Asana', () => {
    const plane = { plane_workspace: 'acme', plane_project: 'SEC', plane_url: '' }
    expect(
      isConnected(card('plane'), { secrets_set: { plane_api_key: true }, values: plane }),
    ).toBe(true)
    expect(
      isConnected(card('asana'), {
        secrets_set: { asana_token: true },
        values: { asana_project_id: '' },
      }),
    ).toBe(false)
  })

  it('names the new channels in summaries and rules', () => {
    expect(deliveryText({ matrix: 'sent', googlechat: 'error: X', slack: 'off' })).toBe(
      'Matrix sent, Google Chat failed',
    )
    expect(CHANNEL_NAMES.matrix).toBe('Matrix')
    expect(CHANNEL_NAMES.googlechat).toBe('Google Chat')
  })

  it('keeps Plane and Asana as an app’s tracker', () => {
    expect(savedTracker({ issue_tracker: 'plane' } as App)).toBe('plane')
    expect(savedTracker({ issue_tracker: 'asana' } as App)).toBe('asana')
    expect(savedTracker({ issue_tracker: 'trello' } as App)).toBe('github')
  })

  it('links a Plane work item by its key and an Asana task by name', () => {
    render(
      <>
        <TrackerIssueLink issue={{ tracker: 'plane', key: 'SEC-3', url: 'https://p/x' }} />
        <TrackerIssueLink issue={{ tracker: 'asana', key: '', url: 'https://a/y' }} />
      </>,
    )
    expect(screen.getByRole('link', { name: /Plane SEC-3/ })).toHaveAttribute('href', 'https://p/x')
    expect(screen.getByRole('link', { name: /Asana task/ })).toHaveAttribute('href', 'https://a/y')
  })
})
