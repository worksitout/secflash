// The extra plain settings of a card (Linear's team, Jira's site, email and project), below its
// key. Saved together; the API checks each one, so a wrong Jira site shows its error and stays typed.
// Uses: lib/integrationTypes, ui/input, ui/button, useSave. Used by: IntegrationDetail.
import { useState } from 'react'
import type { SettingsData } from '@/api/types'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'
import type { Integration } from '@/lib/integrationTypes'
import { useSave } from './useSave'

export function PlainFields({ it, settings }: { it: Integration; settings: SettingsData }) {
  const { put, busy } = useSave()
  const fields = it.fields ?? []
  const saved = Object.fromEntries(fields.map((f) => [f.key, settings.values[f.key] ?? '']))
  const [form, setForm] = useState<Record<string, string>>(saved)
  const dirty = fields.some((f) => form[f.key] !== saved[f.key])
  return (
    <div className="space-y-3">
      {fields.map((f) => (
        <div key={f.key}>
          <Label htmlFor={`${it.id}-${f.key}`} className="mb-1.5">
            {f.label}
          </Label>
          <Input
            id={`${it.id}-${f.key}`}
            autoComplete="off"
            spellCheck={false}
            placeholder={f.placeholder}
            value={form[f.key]}
            onChange={(e) => setForm((old) => ({ ...old, [f.key]: e.target.value }))}
            className="font-mono"
          />
          {f.help && <p className="mt-1 text-xs text-muted">{f.help}</p>}
        </div>
      ))}
      <Button disabled={busy || !dirty} onClick={() => void put(form, `${it.name} saved`)}>
        Save
      </Button>
    </div>
  )
}
