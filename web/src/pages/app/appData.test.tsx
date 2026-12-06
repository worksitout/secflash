// Tests for the data helpers behind the app pages: email rows, script grouping, vitals ratings,
// alert kind settings, and the score cell with no data.
// Uses: vitest, @testing-library/react, EmailSection, privacyData, lib/vitals, lib/alertKinds. Used by: `pnpm test`.
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { SecretField } from '@/components/SecretField'
import { AreaStatCell } from '@/components/StatStrip'
import { rate } from '@/lib/vitals'
import { deliveryText } from '@/lib/alertDelivery'
import { emailRows } from './EmailSection'
import { groupByCompany } from './privacyData'

describe('emailRows', () => {
  it('marks what is found and what is missing', () => {
    const rows = emailRows({
      spf: ['v=spf1 -all'],
      dmarc: [],
      dkim_selectors_found: [],
      mx: ['mx.a.com'],
    })
    expect(rows.map((r) => [r.name, r.found])).toEqual([
      ['SPF', true],
      ['DMARC', false],
      ['DKIM', false],
      ['MX', true],
    ])
  })
  it('calls a DMARC policy of none weak', () => {
    const rows = emailRows({ dmarc: ['v=DMARC1; p=none'], dmarc_policy: 'none' })
    expect(rows[1]).toMatchObject({ found: true, weak: true })
  })
})

describe('groupByCompany', () => {
  it('groups third-party scripts by owner and ignores first-party ones', () => {
    const script = (url: string, owner: string, bytes: number, third = true) => ({
      url,
      host: new URL(url).host,
      third_party: third,
      owner,
      bytes,
    })
    const groups = groupByCompany({
      pages: [
        {
          url: 'https://a.test/',
          final_url: 'https://a.test/',
          status: 200,
          cookies: [],
          third_party_hosts: [],
          requests: 4,
          scripts: [
            script('https://www.googletagmanager.com/gtm.js', 'Google Tag Manager', 1000),
            script('https://www.google-analytics.com/a.js', 'Google Tag Manager', 500),
            script('https://cdn.x.test/x.js', '', 200),
            script('https://a.test/app.js', '', 9000, false),
          ],
        },
      ],
    })
    expect(groups.map((g) => [g.company, g.scripts, g.bytes])).toEqual([
      ['Google Tag Manager', 2, 1500],
      ['Unknown owner', 1, 200],
    ])
  })
})

describe('rate', () => {
  it('uses the Core Web Vitals thresholds', () => {
    expect(rate('lcp', 2400)).toBe('good')
    expect(rate('lcp', 3000)).toBe('needs-work')
    expect(rate('lcp', 4500)).toBe('poor')
    expect(rate('cls', 0.26)).toBe('poor')
    expect(rate('inp', null)).toBeNull()
  })
})

describe('alert kind settings', () => {
  it('describes delivery without the channels that are off', () => {
    expect(deliveryText({ email: 'sent', webhook: 'error: HTTPStatusError' })).toBe(
      'Email sent, Webhook failed',
    )
    expect(deliveryText({ email: 'off', webhook: 'off' })).toBe('')
    expect(deliveryText({ ntfy: 'held', telegram: 'skipped' })).toBe(
      'ntfy held for later, Telegram skipped by its rule',
    )
  })
})

describe('AreaStatCell', () => {
  it('shows No data yet for a null score, never a number', () => {
    render(<AreaStatCell label="Speed" score={null} />)
    expect(screen.getByText('No data yet')).toBeInTheDocument()
  })
  it('shows the score when there is one', () => {
    render(<AreaStatCell label="Security" score={72} />)
    expect(screen.getByText('72')).toBeInTheDocument()
  })
})

describe('SecretField', () => {
  it('shows Set with Replace and Clear and no value when the secret exists', () => {
    render(<SecretField id="k" label="Key" isSet onSave={() => {}} onClear={() => {}} />)
    expect(screen.getByText('Set')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Replace' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Clear' })).toBeInTheDocument()
    expect(screen.queryByRole('textbox')).toBeNull()
  })
  it('keeps the typed secret when the save fails, and clears it when it works', async () => {
    let ok = false
    render(
      <SecretField
        id="k"
        label="Key"
        isSet={false}
        onSave={() => Promise.resolve(ok)}
        onClear={() => {}}
      />,
    )
    const input = screen.getByLabelText('Key') as HTMLInputElement
    fireEvent.change(input, { target: { value: 'sk-secret' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(input.value).toBe('sk-secret'))
    ok = true
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(input.value).toBe(''))
  })
})
