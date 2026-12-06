// Tests for Alerts → Message text: a closed group says how many messages it has and how many were
// changed, an opened group shows each message's fields filled with the words in use and a preview
// with the sample values that follows the typing, a placeholder insert puts {name} where the cursor
// was, a dropped required placeholder or an unknown one blocks Save with the reason, Save sends the
// words, Reset to default shows only on a changed message, and Reset all asks first.
// Uses: vitest, @testing-library/react, MessageTexts, demo/fixtures/alertTexts. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ALERT_TEXTS } from '@/demo/fixtures/alertTexts'
import { MessageTexts } from './MessageTexts'

const save = vi.fn()
const resetOne = vi.fn()
const resetAll = vi.fn()

vi.mock('@/api/hooks-alerts', () => ({
  useAlertTexts: () => ({ isLoading: false, data: ALERT_TEXTS }),
  useSaveAlertText: () => ({ mutate: save, isPending: false }),
  useResetAlertText: () => ({ mutate: resetOne, isPending: false }),
  useResetAlertTexts: () => ({ mutate: resetAll, isPending: false }),
}))

beforeEach(() => {
  save.mockReset()
  resetOne.mockReset()
  resetAll.mockReset()
})

async function openUptime() {
  const user = userEvent.setup()
  render(<MessageTexts />)
  await user.click(
    within(screen.getByTestId('texts-uptime')).getByRole('button', { name: /Uptime/ }),
  )
  return user
}

it('says per group how many messages there are and how many changed', () => {
  render(<MessageTexts />)
  expect(screen.getByText('1 of 5 changed')).toBeInTheDocument()
  const uptime = screen.getByTestId('texts-uptime')
  expect(within(uptime).getByText('3 messages')).toBeInTheDocument()
  expect(within(uptime).getByText('1 changed')).toBeInTheDocument()
  expect(screen.queryByLabelText('Title')).not.toBeInTheDocument()
})

it('fills each message with the words in use and previews them with sample values', async () => {
  await openUptime()
  const down = screen.getByTestId('text-app_down')
  expect(within(down).getByLabelText('Title')).toHaveValue('DOWN: {app} ({issue})')
  expect(within(down).getByText('Changed from the default')).toBeInTheDocument()
  expect(
    within(screen.getByTestId('preview-app_down')).getByText('DOWN: Harbor Shop (Site is down)'),
  ).toBeInTheDocument()
  const up = screen.getByTestId('text-app_up')
  expect(within(up).queryByText('Changed from the default')).not.toBeInTheDocument()
  expect(within(up).queryByRole('button', { name: /Reset to default/ })).not.toBeInTheDocument()
  expect(within(down).getByRole('button', { name: /Reset to default/ })).toBeInTheDocument()
})

it('previews as you type and inserts a placeholder where the cursor was', async () => {
  const user = await openUptime()
  const up = screen.getByTestId('text-app_up')
  const title = within(up).getByLabelText('Title')
  await user.clear(title)
  await user.type(title, 'Back: ')
  await user.click(within(up).getByRole('button', { name: '{app}' }))
  expect(title).toHaveValue('Back: {app}')
  expect(
    within(screen.getByTestId('preview-app_up')).getByText('Back: Harbor Shop'),
  ).toBeInTheDocument()
  await user.click(within(up).getByRole('button', { name: 'Save' }))
  expect(save).toHaveBeenCalledWith(
    { id: 'app_up', title: 'Back: {app}', message: '' },
    expect.anything(),
  )
})

it('blocks Save with the reason when a needed placeholder goes or an unknown one comes', async () => {
  const user = await openUptime()
  const up = screen.getByTestId('text-app_up')
  const title = within(up).getByLabelText('Title')
  await user.clear(title)
  await user.type(title, 'Back up')
  expect(within(up).getByText('{app} must stay in the title or the message.')).toBeInTheDocument()
  expect(within(up).getByRole('button', { name: 'Save' })).toBeDisabled()
  await user.type(title, ' {{') // user-event types "{{" as one brace
  expect(within(up).getByText(/A single \{ can't be saved/)).toBeInTheDocument()
  await user.clear(title)
  await user.type(title, '{{app} {{who}')
  expect(within(up).getByText(/Unknown placeholder \{who\}/)).toBeInTheDocument()
  await user.click(within(up).getByRole('button', { name: 'Discard changes' }))
  expect(title).toHaveValue('{app} is back up')
})

it('resets one changed message, and asks before resetting all', async () => {
  const user = await openUptime()
  await user.click(
    within(screen.getByTestId('text-app_down')).getByRole('button', { name: /Reset to default/ }),
  )
  expect(resetOne).toHaveBeenCalledWith('app_down', expect.anything())
  await user.click(screen.getByRole('button', { name: /Reset all/ }))
  const dialog = screen.getByRole('dialog')
  expect(within(dialog).getByText(/The changed message goes back/)).toBeInTheDocument()
  expect(resetAll).not.toHaveBeenCalled()
  await user.click(within(dialog).getByRole('button', { name: 'Reset all' }))
  expect(resetAll).toHaveBeenCalled()
})
