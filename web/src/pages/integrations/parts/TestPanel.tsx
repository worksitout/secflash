// A card's Test button and what the test found: Google, GitHub, Linear, Jira and Healthchecks.io
// check the key (one line per check, saying what is wrong); an alert channel sends a test alert
// and waits to see whether it went out; a hosting account runs a real check and says what it found.
// Test is off until something is saved.
// Uses: hooks-alerts (useIntegrationTest, useSendTestAlert), hooks-cloud, lib/alertDelivery,
// lib/integrationTypes, ui/button, lucide-react. Used by: IntegrationDetail.
import { CircleCheck, CircleX, Loader2, PlugZap } from 'lucide-react'
import { useState } from 'react'
import {
  type IntegrationTestResult,
  useIntegrationTest,
  useSendTestAlert,
} from '@/api/hooks-alerts'
import { useRunCloudCheck, waitForCloudCheck } from '@/api/hooks-cloud'
import { Button } from '@/components/ui/button'
import { waitForDelivery } from '@/lib/alertDelivery'
import type { Integration } from '@/lib/integrationTypes'
import { errorText } from '@/lib/utils'

type Outcome = { ok: boolean; lines: { ok: boolean; text: string }[] }

export function TestPanel({ it, connected }: { it: Integration; connected: boolean }) {
  const integrationTest = useIntegrationTest()
  const alertTest = useSendTestAlert()
  const cloudCheck = useRunCloudCheck()
  const [running, setRunning] = useState(false)
  const [outcome, setOutcome] = useState<Outcome | null>(null)

  async function run() {
    setRunning(true)
    setOutcome(null)
    try {
      if (it.test.kind === 'alert') {
        const channel = it.test.channel
        const alert = await alertTest.mutateAsync(channel)
        const delivery = await waitForDelivery(alert.id, channel)
        const state = delivery?.[channel]
        setOutcome(
          state === 'sent'
            ? { ok: true, lines: [{ ok: true, text: 'Sent. Check that it arrived.' }] }
            : {
                ok: false,
                lines: [
                  {
                    ok: false,
                    text: state
                      ? 'Sending failed. Check the settings above; the Alerts page shows the error.'
                      : 'No answer yet. The test alert is on the Alerts page.',
                  },
                ],
              },
        )
      } else if (it.test.kind === 'cloud') {
        const started = Date.now()
        await cloudCheck.mutateAsync(it.test.provider)
        const row = await waitForCloudCheck(it.test.provider, started - 5000)
        const ok = row?.status === 'done'
        const n = row?.findings.length ?? 0
        const text = ok
          ? `Works. Found ${n} issue${n === 1 ? '' : 's'}; see the Cloud page.`
          : row?.error || 'No answer yet. The result will be on the Cloud page.'
        setOutcome({ ok, lines: [{ ok, text }] })
      } else if (it.test.kind !== 'none') {
        const r: IntegrationTestResult = await integrationTest.mutateAsync(it.test.kind)
        const lines = r.checks.map((c) => ({ ok: c.ok, text: `${c.name}: ${c.message}` }))
        if (r.message) lines.unshift({ ok: r.ok, text: r.message })
        setOutcome({ ok: r.ok, lines })
      }
    } catch (e) {
      setOutcome({ ok: false, lines: [{ ok: false, text: errorText(e) }] })
    } finally {
      setRunning(false)
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-3">
        <Button variant="secondary" disabled={!connected || running} onClick={() => void run()}>
          {running ? <Loader2 className="animate-spin" /> : <PlugZap />}
          {running ? 'Testing...' : 'Test'}
        </Button>
        {!connected && <span className="text-sm text-muted">Save it first, then test.</span>}
      </div>
      {outcome && (
        <ul aria-live="polite" className="space-y-1.5 text-sm">
          {outcome.lines.map((l, i) => (
            <li key={i} className="flex items-start gap-2">
              {l.ok ? (
                <CircleCheck className="mt-0.5 size-4 shrink-0 text-ok" aria-label="Works" />
              ) : (
                <CircleX className="mt-0.5 size-4 shrink-0 text-critical" aria-label="Problem" />
              )}
              <span>{l.text}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
