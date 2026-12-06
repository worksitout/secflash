// The Email card's fields: a Provider dropdown (picking one fills host, port and security, and
// the pop-up's steps follow it), a region list for providers with regional hosts, the SMTP fields,
// an explicit Security setting (STARTTLS, SSL/TLS or None) and the write-only password.
// Uses: lib/emailProviders, SecretField, ui/input, ui/button, useSave. Used by: IntegrationDetail.
import { TriangleAlert } from 'lucide-react'
import { useState } from 'react'
import type { SettingsData } from '@/api/types'
import { SecretField } from '@/components/SecretField'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import {
  EMAIL_PROVIDERS,
  SECURITY_OPTIONS,
  type Security,
  providerById,
  regionFor,
  securityFromPort,
} from '@/lib/emailProviders'
import { useSave } from './useSave'

const TEXT_FIELDS = [
  ['smtp_user', 'User'],
  ['smtp_from', 'From address'],
  ['alert_email_to', 'Send alerts to'],
] as const

type Form = Record<
  'smtp_host' | 'smtp_port' | 'smtp_security' | 'smtp_user' | 'smtp_from' | 'alert_email_to',
  string
>

export function EmailFields({
  settings,
  provider,
  onProvider,
}: {
  settings: SettingsData
  provider: string
  onProvider: (id: string) => void
}) {
  const { put, busy } = useSave()
  const v = settings.values
  const [form, setForm] = useState<Form>(() => ({
    smtp_host: v.smtp_host ?? '',
    smtp_port: v.smtp_port ?? '',
    // Installs from before this setting: what the server did, guessed from the port.
    smtp_security: v.smtp_security || securityFromPort(v.smtp_port || '587'),
    smtp_user: v.smtp_user ?? '',
    smtp_from: v.smtp_from ?? '',
    alert_email_to: v.alert_email_to ?? '',
  }))
  const p = providerById(provider)
  const set = (k: keyof Form, value: string) => setForm((f) => ({ ...f, [k]: value }))

  function pick(id: string) {
    onProvider(id)
    const next = providerById(id)
    if (!next) return
    setForm((f) => ({
      ...f,
      smtp_host: next.host || (id === 'custom' ? f.smtp_host : ''),
      smtp_port: next.port,
      smtp_security: next.security,
      smtp_user: next.user ?? (f.smtp_user === 'resend' ? '' : f.smtp_user),
    }))
  }

  const region = p ? regionFor(p, form.smtp_host) : undefined
  return (
    <div className="space-y-4">
      <div>
        <Label htmlFor="email-provider" className="mb-1.5">
          Provider
        </Label>
        <Select
          id="email-provider"
          value={provider}
          placeholder="Pick your mail provider"
          onValueChange={pick}
        >
          {EMAIL_PROVIDERS.map((ep) => (
            <option key={ep.id} value={ep.id}>
              {ep.name}
            </option>
          ))}
        </Select>
      </div>
      {p?.regions && (
        <div>
          <Label htmlFor="email-region" className="mb-1.5">
            {p.id === 'zoho' ? 'Account type' : 'Region'}
          </Label>
          <Select
            id="email-region"
            value={region?.id ?? ''}
            onValueChange={(v) => {
              const r = p.regions?.find((x) => x.id === v)
              if (r) set('smtp_host', r.host)
            }}
          >
            {p.regions.map((r) => (
              <option key={r.id} value={r.id}>
                {r.label}
              </option>
            ))}
          </Select>
        </div>
      )}
      <div className="grid grid-cols-[minmax(0,1fr)_5.5rem_7.5rem] gap-3">
        <div>
          <Label htmlFor="email-smtp_host" className="mb-1.5">
            Host
          </Label>
          <Input
            id="email-smtp_host"
            autoComplete="off"
            placeholder="smtp.example.com"
            value={form.smtp_host}
            onChange={(e) => set('smtp_host', e.target.value)}
          />
        </div>
        <div>
          <Label htmlFor="email-smtp_port" className="mb-1.5">
            Port
          </Label>
          <Input
            id="email-smtp_port"
            autoComplete="off"
            inputMode="numeric"
            placeholder="587"
            value={form.smtp_port}
            onChange={(e) => set('smtp_port', e.target.value)}
          />
        </div>
        <div>
          <Label htmlFor="email-smtp_security" className="mb-1.5">
            Security
          </Label>
          <Select
            id="email-smtp_security"
            value={form.smtp_security}
            onValueChange={(v) => set('smtp_security', v as Security)}
          >
            {SECURITY_OPTIONS.map((o) => (
              <option key={o.id} value={o.id}>
                {o.label}
              </option>
            ))}
          </Select>
        </div>
      </div>
      {form.smtp_security === 'none' && (
        <p className="flex items-start gap-2 text-xs text-medium">
          <TriangleAlert className="mt-px size-3.5 shrink-0" aria-hidden />
          Without encryption the password and alerts travel in plain text. Use None only for a mail
          server on this machine or your private network.
        </p>
      )}
      <div className="grid grid-cols-2 gap-3">
        {TEXT_FIELDS.map(([key, label]) => (
          <div key={key} className={key === 'smtp_user' ? 'col-span-2' : undefined}>
            <Label htmlFor={`email-${key}`} className="mb-1.5">
              {label}
            </Label>
            <Input
              id={`email-${key}`}
              autoComplete="off"
              placeholder={key === 'smtp_user' ? p?.userHint : 'you@example.com'}
              value={form[key]}
              onChange={(e) => set(key, e.target.value)}
            />
          </div>
        ))}
      </div>
      <Button
        disabled={busy}
        onClick={() => put({ ...form, smtp_provider: provider }, 'Email settings saved')}
      >
        Save
      </Button>
      <SecretField
        id="email-password"
        label={p?.passwordLabel ?? 'Password'}
        isSet={settings.secrets_set.smtp_password ?? false}
        busy={busy}
        placeholder={p?.passwordLabel ?? 'Password'}
        help="Stored encrypted. It is never shown again after you save it."
        onSave={(pw) => put({ smtp_password: pw }, 'Email password saved')}
        onClear={() => put({ smtp_password: '' }, 'Email password removed')}
      />
    </div>
  )
}
