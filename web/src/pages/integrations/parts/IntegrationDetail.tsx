// One card's detail inside the Integrations pop-up: a top row with the arrow back to the grid and
// the close X, the logo, name and status (Google lists both services its one key covers), then two
// even columns: numbered steps with links on a recessed background on the left ("Where to get it"),
// and on the right the key link, the fields, Clear and a Test that says what is wrong. Email's
// steps and key link follow the provider picked in its fields. GitHub's lists the apps with and
// without a repo. A member sees the steps; the Connect column says an admin does it.
// Uses: lib/integrationTypes, lib/emailProviders, Logo, HowItWorks, AdminOnly, ui/dialog,
// ui/button, EmailFields, GithubAppRepos, KeyFields, PlainFields, TestPanel,
// IntegrationCard (ConnectionStatus). Used by: IntegrationsModal.
import { ArrowLeft, ExternalLink } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { SettingsData } from '@/api/types'
import { AdminOnlyNote } from '@/components/AdminOnly'
import { Logo } from '@/components/Logo'
import { HowItWorks } from '@/components/HowItWorks'
import { Button } from '@/components/ui/button'
import { DialogCloseButton, DialogTitle } from '@/components/ui/dialog'
import { PICK_STEPS, detectProvider, providerById } from '@/lib/emailProviders'
import { type Integration, type Step, isConnected } from '@/lib/integrationTypes'
import { cn } from '@/lib/utils'
import { EmailFields } from '../EmailFields'
import { GithubAppRepos } from '../GithubAppRepos'

import { PlainFields } from '../PlainFields'
import { ConnectionStatus } from './IntegrationCard'
import { KeyField, TelegramField, VercelTeamField } from './KeyFields'
import { statusOf } from './status'
import { TestPanel } from './TestPanel'

export function IntegrationDetail({
  it,
  settings,
  onBack,
}: {
  it: Integration
  /** null: a member, who sees the steps but not the fields. */
  settings: SettingsData | null
  onBack: () => void
}) {
  const back = useRef<HTMLButtonElement>(null)
  useEffect(() => back.current?.focus(), [])
  const connected = settings ? isConnected(it, settings) : false
  // Email: the steps, key link and note follow the provider picked in the fields.
  const [provider, setProvider] = useState(() =>
    detectProvider(settings?.values.smtp_provider ?? '', settings?.values.smtp_host ?? ''),
  )
  const ep = it.id === 'email' ? providerById(provider) : undefined
  const steps = it.id === 'email' ? (ep?.steps ?? PICK_STEPS) : it.steps
  const keyLink = it.id === 'email' ? ep?.keyLink : it.keyLink
  const note = it.id === 'email' ? ep?.note : it.note

  // Each column scrolls on its own, so the field stays in view while you follow the steps.
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex items-center gap-3 border-b border-line px-5 py-2.5">
        <Button ref={back} variant="ghost" size="sm" onClick={onBack}>
          <ArrowLeft aria-hidden />
          All integrations
        </Button>
        <DialogCloseButton className="ml-auto" />
      </div>

      <div className="flex items-center gap-4 border-b border-line px-8 py-3">
        <Logo icon={it.logo} size="lg" />
        <div className="min-w-0 flex-1">
          <DialogTitle className="pr-0">{it.name}</DialogTitle>
          {it.services && (
            <dl className="mt-2 grid grid-cols-2 text-sm">
              {it.services.map((s, i) => (
                <div
                  key={s.name}
                  className={cn('space-y-0.5', i === 0 ? 'pr-5' : 'border-l border-line pl-5')}
                >
                  <dt className="font-semibold">{s.name}</dt>
                  <dd className="text-muted">{s.purpose}</dd>
                </div>
              ))}
            </dl>
          )}
        </div>
        {settings && <ConnectionStatus status={statusOf(it, settings)} />}
      </div>

      <div className="grid min-h-0 flex-1 grid-cols-2">
        <section
          aria-labelledby={`${it.id}-steps`}
          className="min-h-0 overflow-y-auto bg-well px-8 py-6"
        >
          <h3 id={`${it.id}-steps`} className="mb-4 text-sm font-semibold">
            Where to get it
          </h3>
          {it.intro && (
            <div className="-mt-2 mb-4 space-y-1">
              <p className="text-sm text-muted">{it.intro}</p>
              {it.introMore && (
                <HowItWorks>
                  <p>{it.introMore}</p>
                </HowItWorks>
              )}
            </div>
          )}
          <ol className="space-y-4 text-sm">
            {steps.map((step, i) => (
              <StepItem key={`${provider}-${i}`} n={i + 1} step={step} />
            ))}
          </ol>
          {note && (
            <p className="mt-6 rounded-md border border-line bg-card px-3 py-2.5 text-xs text-muted">
              {note}
            </p>
          )}
          {it.id === 'github' && settings && <GithubAppRepos connected={connected} />}
        </section>

        <section
          aria-labelledby={`${it.id}-connect`}
          className="flex min-h-0 flex-col gap-5 overflow-y-auto border-l border-line p-6"
        >
          <h3 id={`${it.id}-connect`} className="text-sm font-semibold">
            Connect
          </h3>
          {settings ? (
            <>
              {keyLink && (
                <Button asChild variant="secondary" className="w-full">
                  <a href={keyLink.href} target="_blank" rel="noreferrer noopener">
                    {keyLink.label}
                    <ExternalLink aria-hidden />
                  </a>
                </Button>
              )}
              <ConnectFields
                it={it}
                settings={settings}
                connected={connected}
                provider={provider}
                onProvider={setProvider}
              />
              <div className="mt-auto border-t border-line pt-4">
                {it.test.kind !== 'none' && <TestPanel it={it} connected={connected} />}
              </div>
            </>
          ) : (
            <AdminOnlyNote>An admin connects it.</AdminOnlyNote>
          )}
        </section>
      </div>
    </div>
  )
}

function ConnectFields({
  it,
  settings,
  connected,
  provider,
  onProvider,
}: {
  it: Integration
  settings: SettingsData
  connected: boolean
  provider: string
  onProvider: (id: string) => void
}) {
  if (it.id === 'email')
    return <EmailFields settings={settings} provider={provider} onProvider={onProvider} />
  if (it.id === 'telegram') return <TelegramField isSet={connected} />

  if (it.id === 'vercel')
    return (
      <>
        <KeyField it={it} isSet={connected} />
        <VercelTeamField value={settings.values.vercel_team_id ?? ''} />
      </>
    )
  if (it.fields && it.secretKey)
    return (
      <>
        <KeyField it={it} isSet={Boolean(settings.secrets_set[it.secretKey])} />
        <PlainFields it={it} settings={settings} />
      </>
    )
  return <KeyField it={it} isSet={connected} />
}

function StepItem({ n, step }: { n: number; step: Step }) {
  return (
    <li className="flex gap-3">
      <span
        aria-hidden
        className="flex size-6 shrink-0 items-center justify-center rounded-full bg-raised text-xs font-semibold"
      >
        {n}
      </span>
      <div className="min-w-0 pt-0.5">
        {step.text}{' '}
        {step.href && (
          <a
            href={step.href}
            target="_blank"
            rel="noreferrer noopener"
            className="inline-flex items-center gap-1 underline underline-offset-2"
          >
            {new URL(step.href).host}
            <ExternalLink className="size-3" aria-hidden />
          </a>
        )}
        {step.code && (
          <code className="mt-1.5 block w-fit max-w-full break-all rounded-sm bg-raised px-2 py-1 font-mono text-xs">
            {step.code}
          </code>
        )}
      </div>
    </li>
  )
}
