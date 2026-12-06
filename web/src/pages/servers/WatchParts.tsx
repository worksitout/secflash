// WatchParts: what the updates and backup watch adds to three protection rows on the box SecFlash
// runs on. WatchLine is the short line under a row (updates waiting, last run, reboot waiting;
// last good backup and restore test; newer images). WatchDetails is the same in full inside the
// row's dialog, with the backup alert hours (admins), the restore test's commands and its
// "I ran a restore test" button, and the list of newer images. A box that never had a backup
// shows nothing about backups here.
// Uses: hooks-servers (useSetBackupAlert, useRecordRestoreTest), ProtectionSteps, Ago, AdminOnly,
// ui/button, ui/select, ui/input (Label), lib/utils. Used by: ProtectionCards.
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import type { components } from '@/api/schema'
import { useRecordRestoreTest, useSetBackupAlert } from '@/api/hooks-servers'
import { AdminOnlyHint, useIsAdmin } from '@/components/AdminOnly'
import { Ago } from '@/components/Ago'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { cn, dateOnly, dateTime, errorText } from '@/lib/utils'
import { ProtectionSteps } from './ProtectionSteps'

export type Watch = components['schemas']['ServerWatchOut']
type Item = components['schemas']['ProtectionOut']

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

function Bit({ warn, children }: { warn?: boolean; children: ReactNode }) {
  return <span className={warn ? 'text-medium' : undefined}>{children}</span>
}

function updateBits(watch: Watch): ReactNode[] {
  const u = watch.updates
  if (!u) return []
  const bits: ReactNode[] = []
  if (!u.pending_readable) {
    if (u.pending_note) bits.push(<Bit key="wait">Waiting updates can’t be read here</Bit>)
  } else if (u.waiting > 0) {
    bits.push(
      <Bit key="wait" warn={u.waiting_too_long}>
        {plural(u.waiting, 'security update')} waiting
        {u.oldest_since && <Ago iso={u.oldest_since} prefix=", first seen " />}
      </Bit>,
    )
  } else {
    bits.push(<Bit key="wait">No security updates waiting</Bit>)
  }
  if (u.auto === 'on') {
    bits.push(
      <Bit key="run" warn={u.last_run_stale}>
        {u.last_run_at ? <Ago iso={u.last_run_at} prefix="Last ran " /> : 'No run recorded yet'}
      </Bit>,
    )
  }
  if (u.reboot_needed) {
    bits.push(
      <Bit key="reboot" warn={u.reboot_too_long}>
        <Ago iso={u.reboot_since} prefix="Reboot waiting since " />
      </Bit>,
    )
  }
  return bits
}

function restoreText(watch: Watch): string {
  return watch.restore_test
    ? `Last restore test: ${dateOnly(watch.restore_test.at)}`
    : 'No restore test yet'
}

function backupBits(watch: Watch): ReactNode[] {
  const b = watch.backup
  if (!b.known && !watch.restore_test) return []
  const bits: ReactNode[] = []
  if (b.known) {
    bits.push(
      <Bit key="last" warn={b.old || b.missing}>
        {b.last_ok ? (
          <Ago iso={b.last_ok} prefix="Last good backup: " />
        ) : (
          'Last good backup: its record is gone'
        )}
      </Bit>,
    )
  }
  bits.push(<Bit key="test">{restoreText(watch)}</Bit>)
  return bits
}

function bitsFor(id: string, watch: Watch): ReactNode[] {
  if (id === 'auto_patches') return updateBits(watch)
  if (id === 'backups') return backupBits(watch)
  if (id === 'diun' && watch.images.length > 0)
    return [<Bit key="images">{plural(watch.images.length, 'newer image')}</Bit>]
  return []
}

/** The short line under a protection row; nothing when the watch has nothing to say about it. */
export function WatchLine({
  id,
  watch,
  className,
}: {
  id: string
  watch: Watch | null | undefined
  className?: string
}) {
  const bits = watch ? bitsFor(id, watch) : []
  if (!bits.length) return null
  return (
    <p className={cn('mt-1 flex flex-wrap gap-x-4 gap-y-0.5 text-xs text-muted', className)}>
      {bits}
    </p>
  )
}

function Fact({ label, warn, children }: { label: string; warn?: boolean; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-1.5 text-sm">
      <dt className="shrink-0 text-muted">{label}</dt>
      <dd className={cn('min-w-0 text-right', warn ? 'text-medium' : 'text-fg')}>{children}</dd>
    </div>
  )
}

function WatchState({ watch }: { watch: Watch }) {
  if (watch.timer_off)
    return (
      <p className="mt-2 text-xs text-muted">
        The watch is off. <Link to="/schedules">Schedules</Link>
      </p>
    )
  if (watch.error)
    return <p className="mt-2 text-xs text-muted">The last look failed: {watch.error}</p>
  if (!watch.checked_at) return null
  return <Ago iso={watch.checked_at} prefix="Looked " className="mt-2 block text-xs text-muted" />
}

function UpdatesDetails({ watch }: { watch: Watch }) {
  const u = watch.updates
  if (!u) return <WatchState watch={watch} />
  return (
    <section className="mt-5">
      <h3 className="text-sm font-semibold">Updates</h3>
      <dl className="mt-1 divide-y divide-line">
        <Fact label="Security updates waiting" warn={u.waiting_too_long}>
          {!u.pending_readable ? (
            u.pending_note || 'Not read yet'
          ) : u.waiting === 0 ? (
            'None'
          ) : (
            <>
              {u.waiting}
              {u.oldest_since && <Ago iso={u.oldest_since} prefix=", first seen " />}
              {u.packages.length > 0 && (
                <span className="mt-0.5 block font-mono text-xs break-all text-muted">
                  {u.packages.join(', ')}
                  {u.waiting > u.packages.length && ` and ${u.waiting - u.packages.length} more`}
                </span>
              )}
            </>
          )}
        </Fact>
        <Fact label="Automatic updates last ran" warn={u.last_run_stale}>
          {u.last_run_at ? dateTime(u.last_run_at) : 'No run recorded'}
        </Fact>
        <Fact label="Reboot" warn={u.reboot_too_long}>
          {u.reboot_needed ? (
            <Ago iso={u.reboot_since} prefix="Waiting since " />
          ) : (
            'Not needed'
          )}
        </Fact>
      </dl>
      <WatchState watch={watch} />
    </section>
  )
}

function BackupAlert({ watch, serverId }: { watch: Watch; serverId: number }) {
  const save = useSetBackupAlert()
  const admin = useIsAdmin()
  return (
    <div className="mt-3 flex items-center gap-3">
      <Label htmlFor="backup-alert" className="text-sm">
        Alert when the last good backup is older than
      </Label>
      <Select
        id="backup-alert"
        className="w-32"
        value={watch.backup.alert_hours}
        disabled={save.isPending || !admin}
        onValueChange={(v) =>
          save.mutate(
            { id: serverId, hours: Number(v) },
            {
              onSuccess: () => toast.success('Saved'),
              onError: (e) => toast.error(errorText(e)),
            },
          )
        }
      >
        {watch.backup.choices.map((c) => (
          <option key={c.hours} value={c.hours}>
            {c.label}
          </option>
        ))}
      </Select>
      {!admin && <AdminOnlyHint />}
    </div>
  )
}

function BackupDetails({ item, watch, serverId }: { item: Item; watch: Watch; serverId: number }) {
  const record = useRecordRestoreTest()
  const b = watch.backup
  const steps = item.test_steps ?? []
  return (
    <>
      {b.known && (
        <section className="mt-5">
          <h3 className="text-sm font-semibold">Last good backup</h3>
          <p className={cn('mt-1 text-sm', b.old || b.missing ? 'text-medium' : 'text-fg')}>
            {b.last_ok ? dateTime(b.last_ok) : 'Its record is gone.'}
          </p>
          <BackupAlert watch={watch} serverId={serverId} />
          <WatchState watch={watch} />
        </section>
      )}
      {steps.length > 0 && (b.known || watch.restore_test) && (
        <section className="mt-5">
          <h3 className="text-sm font-semibold">Restore test</h3>
          <ProtectionSteps steps={steps} />
          <div className="mt-3 flex items-center gap-3">
            <span className="text-sm text-muted">{restoreText(watch)}</span>
            <Button
              variant="secondary"
              size="sm"
              className="ml-auto"
              disabled={record.isPending}
              onClick={() =>
                record.mutate(serverId, {
                  onSuccess: () => toast.success('Restore test recorded'),
                  onError: (e) => toast.error(errorText(e)),
                })
              }
            >
              I ran a restore test
            </Button>
          </div>
        </section>
      )}
    </>
  )
}

function NewerImages({ watch }: { watch: Watch }) {
  if (!watch.images.length) return null
  return (
    <section className="mt-5">
      <h3 className="text-sm font-semibold">Newer images</h3>
      <table className="mt-1 w-full text-left text-sm">
        <thead className="text-xs text-muted">
          <tr className="border-b border-line">
            <th className="py-2 pr-3 font-medium">Image</th>
            <th className="px-3 py-2 font-medium">Running</th>
            <th className="px-3 py-2 font-medium">Newer</th>
            <th className="py-2 pl-3 font-medium">First seen</th>
          </tr>
        </thead>
        <tbody>
          {watch.images.map((image) => (
            <tr key={image.image} className="border-b border-line last:border-b-0">
              <td className="py-2 pr-3 font-mono text-xs break-all">{image.image}</td>
              <td className="px-3 py-2 font-mono text-xs">{image.running || 'Not known'}</td>
              <td className="px-3 py-2 font-mono text-xs">
                {image.new_build ? `${image.newer}, new build` : image.newer}
              </td>
              <td className="py-2 pl-3 whitespace-nowrap text-muted">
                {dateOnly(image.first_seen)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}

/** The watch's part of a protection's dialog; nothing for an item it doesn't watch. */
export function WatchDetails({
  item,
  serverId,
  watch,
}: {
  item: Item
  serverId: number
  watch: Watch | null | undefined
}) {
  if (!watch) return null
  if (item.id === 'auto_patches') return <UpdatesDetails watch={watch} />
  if (item.id === 'backups') return <BackupDetails item={item} watch={watch} serverId={serverId} />
  if (item.id === 'diun') return <NewerImages watch={watch} />
  return null
}
