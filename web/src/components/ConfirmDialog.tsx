// ConfirmDialog: the "are you sure?" pop-up before something that can't be undone (revoke a token,
// reject a pending app, clear a saved key). Title as a question, one line on what
// happens, Cancel and the red action button, like the Delete app and Remove server confirms.
// Uses: ui/dialog, ui/button. Used by: AppCard (Reject), McpTab (Revoke), SecretField (Clear).
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '@/components/ui/dialog'

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirm,
  pending = false,
  onConfirm,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** A question: "Revoke Claude Code?". */
  title: string
  /** What happens, ending with "This cannot be undone." when it can't. */
  description: React.ReactNode
  /** The action button's label: "Revoke token". */
  confirm: string
  pending?: boolean
  onConfirm: () => void
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription>{description}</DialogDescription>
        <div className="mt-5 flex justify-end gap-2">
          <DialogClose asChild>
            <Button variant="ghost">Cancel</Button>
          </DialogClose>
          <Button variant="destructive" disabled={pending} onClick={onConfirm}>
            {confirm}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
