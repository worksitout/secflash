// Tests for the alert text rules in the browser: one-pass filling, doubled braces, and the reasons a
// text can't be saved (the same as api/app/services/alert_texts.py).
// Uses: vitest, lib/alertTextFill. Used by: `pnpm test`.
import { fillText, textProblem } from './alertTextFill'

const rules = { placeholders: ['app', 'issue'], required: ['app'], titleMax: 150, messageMax: 1000 }

it('fills placeholders once and never reads a value as a template', () => {
  expect(fillText('{app}: {issue}', { app: 'shop', issue: '{app}' })).toBe('shop: {app}')
  expect(fillText('{{x}} {app} }}', { app: 'shop' })).toBe('{x} shop }')
  expect(fillText('{app} {', { app: 'shop' })).toBe('{app} {')
})

it('says why a text cannot be saved', () => {
  expect(textProblem('{app} up', '', rules)).toBe('')
  expect(textProblem('Up', '{app}', rules)).toBe('')
  expect(textProblem('Up', '', rules)).toBe('{app} must stay in the title or the message.')
  expect(textProblem('{app} {who}', '', rules)).toBe(
    'Unknown placeholder {who}. This message can use: {app}, {issue}.',
  )
  expect(textProblem('{app.name}', '', rules)).toMatch(/Unknown placeholder \{app\.name\}/)
  expect(textProblem('{app} }', '', rules)).toMatch(/A single \} can't be saved/)
  expect(textProblem('{app}\nx', '', rules)).toBe('The title must be one line.')
  expect(textProblem(`${'x'.repeat(150)}{app}`, '', rules)).toMatch(/the most is 150/)
  expect(textProblem(' ', '{app}', rules)).toBe("The title can't be empty.")
})
