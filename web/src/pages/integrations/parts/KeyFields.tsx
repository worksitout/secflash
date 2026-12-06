// The Connect fields of the cards with one key (KeyField: Google, GitHub, ntfy, webhook,
// Healthchecks.io) and Telegram's bot token plus chat ID (stored as one address).
// A saved key reads "•••••••• Saved"; Show asks for a fresh authenticator code (SecretField).
// VercelTeamField is the optional team ID that goes with the Vercel token.
// Uses: SecretField, lib/integrationTypes (telegramUrl), ui/input, ui/button, useSave.
// Used by: IntegrationDetail.
import { useState } from 'react'
import { SecretField } from '@/components/SecretField'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'
import { type Integration, telegramUrl } from '@/lib/integrationTypes'
import { useSave } from '../useSave'

export const SAVED_HELP = 'Stored encrypted. Show needs a code from your authenticator app.'

export function KeyField({ it, isSet }: { it: Integration; isSet: boolean }) {
  const { put, busy } = useSave()
  const key = it.secretKey as string
  return (
    <SecretField
      id={`${it.id}-secret`}
      label={it.keyLabel ?? 'URL'}
      isSet={isSet}
      busy={busy}
      placeholder={it.placeholder}
      revealKey={key}
      help={SAVED_HELP}
      onSave={(v) => put({ [key]: v }, `${it.name} saved`)}
      onClear={() => put({ [key]: '' }, `${it.name} removed`)}
    />
  )
}

export function VercelTeamField({ value }: { value: string }) {
  const { put, busy } = useSave()
  const [team, setTeam] = useState(value)
  return (
    <div className="mt-3">
      <Label htmlFor="vercel-team">Team ID (for team projects)</Label>
      <div className="mt-1 flex gap-2">
        <Input
          id="vercel-team"
          className="font-mono"
          placeholder="team_..."
          value={team}
          onChange={(e) => setTeam(e.target.value)}
        />
        <Button
          variant="secondary"
          disabled={busy}
          onClick={() => void put({ vercel_team_id: team.trim() }, 'Team ID saved')}
        >
          Save
        </Button>
      </div>
    </div>
  )
}

export function TelegramField({ isSet }: { isSet: boolean }) {
  const { put, busy } = useSave()
  const [editing, setEditing] = useState(false)
  const [token, setToken] = useState('')
  const [chat, setChat] = useState('')
  if (isSet && !editing) {
    return (
      <SecretField
        id="telegram-secret"
        label="Bot address"
        isSet
        busy={busy}
        revealKey="telegram_url"
        help="The bot token and chat ID, stored encrypted as one address."
        onSave={() => undefined}
        onReplace={() => setEditing(true)}
        onClear={() => put({ telegram_url: '' }, 'Telegram removed')}
      />
    )
  }
  const ready = /^(bot)?\d+:[\w-]+$/.test(token.trim()) && /^-?\d+$/.test(chat.trim())
  return (
    <div className="space-y-3">
      <div className="grid gap-3">
        <div>
          <Label htmlFor="tg-token" className="mb-1.5">
            Bot token
          </Label>
          <Input
            id="tg-token"
            type="password"
            autoComplete="off"
            spellCheck={false}
            placeholder="123456789:AAH..."
            value={token}
            onChange={(e) => setToken(e.target.value)}
            className="font-mono"
          />
        </div>
        <div>
          <Label htmlFor="tg-chat" className="mb-1.5">
            Chat ID
          </Label>
          <Input
            id="tg-chat"
            autoComplete="off"
            placeholder="123456789"
            value={chat}
            onChange={(e) => setChat(e.target.value)}
            className="font-mono"
          />
        </div>
      </div>
      <div className="flex gap-2">
        <Button
          disabled={busy || !ready}
          onClick={async () => {
            if (!(await put({ telegram_url: telegramUrl(token, chat) }, 'Telegram saved'))) return
            setToken('')
            setChat('')
            setEditing(false)
          }}
        >
          Save
        </Button>
        {isSet && (
          <Button variant="ghost" onClick={() => setEditing(false)}>
            Cancel
          </Button>
        )}
      </div>
      <p className="text-xs text-muted">Stored encrypted as one address.</p>
    </div>
  )
}
