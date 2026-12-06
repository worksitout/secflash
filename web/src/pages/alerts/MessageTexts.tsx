// MessageTexts (Alerts → Message text, admins): every alert message, in the groups of What to
// alert on plus Tests and reminders. A group opens to its messages; each has its title and message
// filled with the words in use, its placeholders as inserts (a click puts one where the cursor
// was), a preview filled with sample values as you type, Save, and Reset to default once it differs
// from the default. Reset all (after a confirm) puts every message back. The link into SecFlash
// that every alert ends with is added when it is sent and is not part of these words.
// Uses: hooks-alerts (useAlertTexts, useSaveAlertText, useResetAlertText, useResetAlertTexts),
// lib/alertTextFill, ConfirmDialog, QueryError, skeletons, ui/*. Used by: AlertsPage.
import { ChevronRight, RotateCcw } from 'lucide-react'
import { useRef, useState } from 'react'
import { toast } from 'sonner'
import {
  useAlertTexts,
  useResetAlertText,
  useResetAlertTexts,
  useSaveAlertText,
} from '@/api/hooks-alerts'
import type { AlertText, AlertTextGroup, AlertTexts } from '@/api/types'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { Input, Label, Textarea } from '@/components/ui/input'
import { fillText, textProblem } from '@/lib/alertTextFill'
import { cn, errorText } from '@/lib/utils'

type Limits = { titleMax: number; messageMax: number }

export function MessageTexts() {
  const texts = useAlertTexts()
  if (texts.isLoading) return <CardSkeleton lines={8} />
  if (!texts.data) return <QueryError query={texts} what="the alert messages" />
  return <TextsList data={texts.data} />
}

function TextsList({ data }: { data: AlertTexts }) {
  const resetAll = useResetAlertTexts()
  const [confirming, setConfirming] = useState(false)
  const [open, setOpen] = useState<Set<string>>(() => new Set())
  const every = data.groups.flatMap((g) => g.messages)
  const changed = every.filter((m) => m.custom).length
  const limits = { titleMax: data.title_max, messageMax: data.message_max }

  function flip(id: string) {
    setOpen((cur) => {
      const next = new Set(cur)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>
          {changed} of {every.length} changed
        </CardTitle>
        <Button
          variant="ghost"
          size="sm"
          disabled={changed === 0}
          onClick={() => setConfirming(true)}
        >
          <RotateCcw /> Reset all
        </Button>
      </CardHeader>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title="Reset every alert message?"
        description={`${changed === 1 ? 'The changed message goes' : `The ${changed} changed messages go`} back to the default words. Alerts already sent keep the words they had.`}
        confirm="Reset all"
        pending={resetAll.isPending}
        onConfirm={() =>
          resetAll.mutate(undefined, {
            onSuccess: () => {
              setConfirming(false)
              toast.success('Every alert message is back to its default')
            },
            onError: (e) => toast.error(errorText(e)),
          })
        }
      />
      <ul className="divide-y divide-line">
        {data.groups.map((group) => (
          <Group
            key={group.id}
            group={group}
            limits={limits}
            open={open.has(group.id)}
            onOpen={() => flip(group.id)}
          />
        ))}
      </ul>
    </Card>
  )
}

function Group({
  group,
  limits,
  open,
  onOpen,
}: {
  group: AlertTextGroup
  limits: Limits
  open: boolean
  onOpen: () => void
}) {
  const changed = group.messages.filter((m) => m.custom).length
  return (
    <li data-testid={`texts-${group.id}`}>
      <button
        type="button"
        aria-expanded={open}
        onClick={onOpen}
        className="flex w-full cursor-pointer items-center gap-4 px-5 py-3.5 text-left hover:bg-raised"
      >
        <span className="w-44 shrink-0 text-body font-medium">{group.label}</span>
        <span className="min-w-0 flex-1 truncate text-sm text-muted">
          {changed ? `${changed} changed` : ''}
        </span>
        <span className="w-24 shrink-0 text-right text-xs text-muted">
          {group.messages.length} message{group.messages.length === 1 ? '' : 's'}
        </span>
        <ChevronRight
          aria-hidden
          className={cn('size-4 shrink-0 text-muted transition-transform', open && 'rotate-90')}
        />
      </button>
      {open && (
        <ul className="divide-y divide-line border-t border-line">
          {group.messages.map((m) => (
            // A new key when the saved words change (saved, reset), so the fields show them.
            <MessageRow key={`${m.id}\n${m.title}\n${m.message}`} msg={m} limits={limits} />
          ))}
        </ul>
      )}
    </li>
  )
}

function MessageRow({ msg, limits }: { msg: AlertText; limits: Limits }) {
  const save = useSaveAlertText()
  const reset = useResetAlertText()
  const [title, setTitle] = useState(msg.title)
  const [message, setMessage] = useState(msg.message)
  const titleRef = useRef<HTMLInputElement>(null)
  const messageRef = useRef<HTMLTextAreaElement>(null)
  const last = useRef<'title' | 'message'>('message')
  const samples = Object.fromEntries(msg.placeholders.map((p) => [p.name, p.sample]))
  const dirty = title !== msg.title || message !== msg.message
  const problem = dirty
    ? textProblem(title.trim(), message.trim(), {
        placeholders: msg.placeholders.map((p) => p.name),
        required: msg.required,
        ...limits,
      })
    : ''
  const previewTitle = fillText(title, samples)
  const previewMessage = fillText(message, samples)

  /** Put {name} where the cursor was in the field used last (the message at first). */
  function insert(name: string) {
    const field = last.current === 'title' ? titleRef.current : messageRef.current
    const value = last.current === 'title' ? title : message
    const set = last.current === 'title' ? setTitle : setMessage
    const token = `{${name}}`
    const start = field?.selectionStart ?? value.length
    const end = field?.selectionEnd ?? start
    set(value.slice(0, start) + token + value.slice(end))
    requestAnimationFrame(() => {
      field?.focus()
      field?.setSelectionRange(start + token.length, start + token.length)
    })
  }

  return (
    <li className="grid grid-cols-2 gap-8 px-5 py-4" data-testid={`text-${msg.id}`}>
      <div className="min-w-0 space-y-2">
        <div className="flex items-baseline gap-3">
          <h3 className="text-sm font-semibold">{msg.name}</h3>
          {msg.custom && <span className="text-xs text-muted">Changed from the default</span>}
        </div>
        <div className="space-y-1">
          <Label htmlFor={`title-${msg.id}`}>Title</Label>
          <Input
            id={`title-${msg.id}`}
            ref={titleRef}
            value={title}
            maxLength={limits.titleMax * 2}
            onFocus={() => (last.current = 'title')}
            onChange={(e) => setTitle(e.target.value)}
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor={`message-${msg.id}`}>Message</Label>
          <Textarea
            id={`message-${msg.id}`}
            ref={messageRef}
            rows={3}
            value={message}
            onFocus={() => (last.current = 'message')}
            onChange={(e) => setMessage(e.target.value)}
          />
        </div>
        {msg.placeholders.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            {msg.placeholders.map((p) => (
              <button
                key={p.name}
                type="button"
                title={`Insert {${p.name}}, for example "${p.sample}"`}
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => insert(p.name)}
                className="cursor-pointer rounded-sm border border-line px-1.5 py-0.5 font-mono text-xs hover:bg-raised"
              >
                {`{${p.name}}`}
              </button>
            ))}
            {msg.required.length > 0 && (
              <span className="ml-1 text-xs text-muted">
                Keep {msg.required.map((n) => `{${n}}`).join(' and ')}
              </span>
            )}
          </div>
        )}
        {problem && <p className="text-xs text-critical-text">{problem}</p>}
        <div className="flex items-center gap-2 pt-1">
          <Button
            size="sm"
            disabled={!dirty || problem !== '' || save.isPending}
            onClick={() =>
              save.mutate(
                { id: msg.id, title, message },
                {
                  onSuccess: () => toast.success(`Saved: ${msg.name}`),
                  onError: (e) => toast.error(errorText(e)),
                },
              )
            }
          >
            Save
          </Button>
          {dirty && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setTitle(msg.title)
                setMessage(msg.message)
              }}
            >
              Discard changes
            </Button>
          )}
          {msg.custom && (
            <Button
              variant="ghost"
              size="sm"
              disabled={reset.isPending}
              onClick={() =>
                reset.mutate(msg.id, {
                  onSuccess: () => toast.success(`Back to the default: ${msg.name}`),
                  onError: (e) => toast.error(errorText(e)),
                })
              }
            >
              <RotateCcw /> Reset to default
            </Button>
          )}
        </div>
      </div>
      <div className="min-w-0">
        <p className="mb-1 text-xs font-medium text-muted">Preview</p>
        <div className="rounded-md bg-raised px-3 py-2.5 text-sm" data-testid={`preview-${msg.id}`}>
          <p className="font-semibold break-words">{previewTitle}</p>
          {previewMessage && (
            <p className="mt-1 break-words whitespace-pre-wrap">{previewMessage}</p>
          )}
        </div>
      </div>
    </li>
  )
}
