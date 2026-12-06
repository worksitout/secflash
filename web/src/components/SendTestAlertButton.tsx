// SendTestAlertButton (admins): "Send test alert", a plain test message through every connected
// channel; waits for the worker to deliver it, says in a toast what each channel did, then reads
// the test alert's status again (the channels it failed on).
// Uses: hooks-alerts.useSendTestAlert, lib/alertDelivery, lib/queryClient, sonner, ui/button.
// Used by: Alerts page header, CommandBar (testResult).
import { Send } from 'lucide-react'
import { toast } from 'sonner'
import { useSendTestAlert } from '@/api/hooks-alerts'
import { Button, type ButtonProps } from '@/components/ui/button'
import { deliveryText, waitForDelivery } from '@/lib/alertDelivery'
import { queryClient } from '@/lib/queryClient'
import { errorText } from '@/lib/utils'

/** After a test alert is queued, wait for the worker to deliver it and say what happened. */
export async function testResult(id: number): Promise<string> {
  const delivery = await waitForDelivery(id)
  if (!delivery)
    return 'Test alert is in the feed. Delivery is still running; check the Alerts page.'
  return (
    deliveryText(delivery) ||
    'Test alert is in the feed. Nothing is connected in Integrations, so nothing was sent.'
  )
}

export function SendTestAlertButton({
  label = 'Send test alert',
  variant = 'secondary',
}: {
  label?: string
  variant?: ButtonProps['variant']
}) {
  const test = useSendTestAlert()
  return (
    <Button
      variant={variant}
      disabled={test.isPending}
      onClick={() =>
        test.mutate(undefined, {
          onSuccess: (alert) => {
            const done = testResult(alert.id).finally(() => {
              void queryClient.invalidateQueries({ queryKey: ['alerts'] })
              void queryClient.invalidateQueries({ queryKey: ['alert-chain'] })
            })
            toast.promise(done, {
              loading: 'Test alert queued, waiting for delivery...',
              success: (text) => text,
              error: 'Could not read the delivery result',
            })
          },
          onError: (e) => toast.error(errorText(e)),
        })
      }
    >
      <Send /> {label}
    </Button>
  )
}
