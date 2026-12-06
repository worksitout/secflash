// Test helper for the app's dropdown (ui/select): opens the field and clicks one option, found by
// its value (as `selectOptions` took for a native select) or by its words.
// Uses: @testing-library/react, @testing-library/user-event. Used by: tests that pick from a dropdown.
import { screen } from '@testing-library/react'
import type { UserEvent } from '@testing-library/user-event'

type Clicker = Pick<UserEvent, 'click'>

export async function pickOption(user: Clicker, field: HTMLElement, option: string | RegExp) {
  await user.click(field)
  const options = screen.getAllByRole('option')
  const hit = options.find((o) =>
    typeof option === 'string'
      ? o.getAttribute('data-value') === option || o.textContent === option
      : option.test(o.textContent ?? ''),
  )
  if (!hit)
    throw new Error(
      `No option ${String(option)} in: ${options.map((o) => o.textContent).join(', ')}`,
    )
  await user.click(hit)
}

/** The words of every option of a dropdown (opened here when it is shut). */
export async function optionTexts(user: Clicker, field: HTMLElement): Promise<string[]> {
  if (field.getAttribute('aria-expanded') !== 'true') await user.click(field)
  return screen.getAllByRole('option').map((o) => o.textContent ?? '')
}
