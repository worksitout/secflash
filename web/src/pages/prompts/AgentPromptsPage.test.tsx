// Tests for the Agent prompts page: the list in groups with a count per place and the pen-test
// chain as one entry that opens to its steps, a filter menu that narrows the list (a prompt with no
// tag in that group still fits; the chain goes as a whole) and keeps the pick in the hash, the Needs
// SecFlash filter, an option that would show nothing greyed and off, a group and stage from the side
// column, a search that finds a step, a row that opens the prompt in a dialog (hash link, Previous /
// Next through the list, or through the chain for a step, Copy as MCP command with this install's
// prompt name) which Esc closes, and a hash that opens a prompt on load.
// Uses: vitest, @testing-library/react, user-event, react-router, AgentPromptsPage (hooks-prompts
// mocked). Used by: `pnpm test`.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router'
import type { AgentPrompt } from '@/api/hooks-prompts'
import { AgentPromptsPage } from './AgentPromptsPage'

const prompt = (
  p: Partial<AgentPrompt> & Pick<AgentPrompt, 'id' | 'title' | 'group'>,
): AgentPrompt => ({
  step: null,
  job: `${p.title} in one line.`,
  hands_on: '',
  needs_secflash: p.group === 'pentest',
  tags: [],
  tasks: [],
  needs: ['get_issues'],
  handover_example: '{}',
  setup: [],
  file: `api/app/agent_roles/${p.id}.md`,
  text: `# ${p.title}\n\nYou do the thing.\n\n## Your job\n\n1. One step.\n\n## Hand-over\n\n\`\`\`json\n{}\n\`\`\`\n`,
  ...p,
})

const PROMPTS: AgentPrompt[] = [
  prompt({
    id: 'pentest_1_scope',
    title: 'Scope keeper',
    group: 'pentest',
    step: '1',
    tags: ['target:web', 'target:api', 'target:mobile', 'access:none', 'push:look'],
    tasks: [{ id: 'scope-form', title: 'Fill the scope form' }],
  }),
  prompt({
    id: 'pentest_4f_mobile',
    title: 'Mobile app',
    group: 'pentest',
    step: '4f',
    tags: ['target:mobile', 'access:none', 'push:look'],
  }),
  prompt({
    id: 'pentest_6_report',
    title: 'Reporter',
    group: 'pentest',
    step: '6',
    tags: ['target:web', 'target:api', 'target:mobile', 'access:none', 'push:look'],
  }),
  prompt({
    id: 'fix_cors',
    title: 'Fix a CORS rule',
    group: 'fix',
    tags: ['target:web', 'target:api', 'stack:nextjs'],
  }),
  prompt({
    id: 'monitoring_triage_alert',
    title: 'Triage an alert',
    group: 'monitoring',
    needs_secflash: true,
    tags: ['target:web', 'target:server'],
  }),
  prompt({
    id: 'write_django',
    title: 'Check as you write, Django',
    group: 'write',
    tags: ['target:code', 'stack:django'],
  }),
]

vi.mock('@/api/hooks-prompts', () => ({
  useAgentPrompts: () => ({
    isPending: false,
    isError: false,
    data: {
      groups: [
        { id: 'pentest', label: 'Pen-test chain' },
        { id: 'fix', label: 'Fix' },
        { id: 'packages', label: 'Packages' },
        { id: 'monitoring', label: 'Monitoring' },
        { id: 'write', label: 'Check as you write' },
      ],
      prompts: PROMPTS,
    },
  }),
}))

function Hash() {
  return <output data-testid="hash">{useLocation().hash}</output>
}

function show(at = '/agent-prompts') {
  return render(
    <MemoryRouter initialEntries={[at]}>
      <Routes>
        <Route
          path="/agent-prompts"
          element={
            <>
              <AgentPromptsPage />
              <Hash />
            </>
          }
        />
      </Routes>
    </MemoryRouter>,
  )
}

const rows = () =>
  [...document.querySelectorAll('a[data-id]')].map((a) => a.getAttribute('data-id'))
const hash = () => screen.getByTestId('hash').textContent
const chain = () => screen.getByRole('button', { name: /Eleven roles/ })
const pick = async (menu: RegExp, option: RegExp) => {
  await userEvent.click(screen.getByRole('button', { name: menu }))
  await userEvent.click(screen.getByRole('menuitemcheckbox', { name: option }))
  await userEvent.keyboard('{Escape}')
}

describe('Agent prompts page', () => {
  it('lists the chain as one entry and every other prompt by group, with a count per place', () => {
    show()
    // The chain's steps stay in its entry until it is opened.
    expect(rows()).toEqual(['fix_cors', 'monitoring_triage_alert', 'write_django'])
    expect(chain()).toHaveAttribute('aria-expanded', 'false')
    expect(chain()).toHaveTextContent('Pen-test chain')
    expect(chain()).toHaveTextContent('3 steps')
    const places = screen.getByRole('navigation', { name: 'Groups' })
    expect(within(places).getByRole('button', { name: /All prompts/ })).toHaveTextContent('6')
    expect(within(places).getByRole('button', { name: /Pen-test chain/ })).toHaveTextContent('3')
    // A group with nothing in it reads as empty, not hidden.
    expect(within(places).getByRole('button', { name: /Packages/ })).toHaveTextContent('0')
    expect(document.querySelector('[aria-live="polite"]')).toHaveTextContent('6 prompts')
  })

  it('opens the chain entry to its steps in order, and an open step walks the chain', async () => {
    show()
    await userEvent.click(chain())
    expect(chain()).toHaveAttribute('aria-expanded', 'true')
    const steps = screen.getByRole('list', { name: 'Pen-test steps' })
    expect(
      within(steps)
        .getAllByRole('link')
        .map((a) => a.getAttribute('data-id')),
    ).toEqual(['pentest_1_scope', 'pentest_4f_mobile', 'pentest_6_report'])
    await userEvent.click(within(steps).getByRole('link', { name: /Mobile app/ }))
    const dialog = screen.getByRole('dialog', { name: /Mobile app/ })
    expect(within(dialog).getByText('2 of 3')).toBeInTheDocument()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Next prompt' }))
    expect(screen.getByRole('dialog', { name: /Reporter/ })).toBeInTheDocument()
    expect(hash()).toBe('#pentest_6_report')
    // The chain ends at its last step; it does not run on into the other prompts.
    expect(screen.getByRole('button', { name: 'Next prompt' })).toBeDisabled()
    await userEvent.click(screen.getByRole('button', { name: 'Previous prompt' }))
    await userEvent.click(screen.getByRole('button', { name: 'Previous prompt' }))
    expect(screen.getByRole('dialog', { name: /Scope keeper/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Previous prompt' })).toBeDisabled()
  })

  it('narrows the list with a filter menu and keeps the pick in the hash', async () => {
    show()
    await pick(/^Stack/, /Next\.js/)
    // Django is out; the chain and the alert prompt have no stack tag, so they fit any stack.
    expect(rows()).toEqual(['fix_cors', 'monitoring_triage_alert'])
    expect(chain()).toBeInTheDocument()
    expect(hash()).toBe('#s=nextjs')
    expect(screen.getAllByText('Any stack')).toHaveLength(2)
    await userEvent.click(screen.getByRole('button', { name: 'Remove Stack: Next.js' }))
    expect(rows()).toHaveLength(3)
    expect(hash()).toBe('')
  })

  it('filters the chain as a whole: it shows with every step when any step fits', async () => {
    show()
    await pick(/^Target/, /Website or web app/)
    expect(rows()).toEqual(['fix_cors', 'monitoring_triage_alert'])
    await userEvent.click(chain())
    // The mobile step has no web tag but comes with the chain.
    expect(rows()).toEqual([
      'pentest_1_scope',
      'pentest_4f_mobile',
      'pentest_6_report',
      'fix_cors',
      'monitoring_triage_alert',
    ])
  })

  it('filters by Needs SecFlash, with a count per option', async () => {
    show()
    await userEvent.click(screen.getByRole('button', { name: /^Needs SecFlash/ }))
    expect(screen.getByRole('menuitemcheckbox', { name: /Yes/ })).toHaveTextContent('4')
    expect(screen.getByRole('menuitemcheckbox', { name: /No/ })).toHaveTextContent('2')
    await userEvent.click(screen.getByRole('menuitemcheckbox', { name: /Yes/ }))
    await userEvent.keyboard('{Escape}')
    expect(rows()).toEqual(['monitoring_triage_alert'])
    expect(chain()).toBeInTheDocument()
    expect(hash()).toBe('#n=yes')
    await pick(/^Needs SecFlash/, /Yes/)
    await pick(/^Needs SecFlash/, /No/)
    expect(rows()).toEqual(['fix_cors', 'write_django'])
    expect(screen.queryByRole('button', { name: /Eleven roles/ })).toBeNull()
  })

  it('greys out an option that would show nothing', async () => {
    show('/agent-prompts#g=fix')
    expect(rows()).toEqual(['fix_cors'])
    await userEvent.click(screen.getByRole('button', { name: /^Target/ }))
    const mobile = screen.getByRole('menuitemcheckbox', { name: /Mobile app/ })
    expect(mobile).toHaveAttribute('aria-disabled', 'true')
    expect(mobile).toHaveTextContent('0')
    expect(screen.getByRole('menuitemcheckbox', { name: /API/ })).not.toHaveAttribute(
      'aria-disabled',
    )
    await userEvent.keyboard('{Escape}')
    await userEvent.click(screen.getByRole('button', { name: /^Needs SecFlash/ }))
    const yes = screen.getByRole('menuitemcheckbox', { name: /Yes/ })
    expect(yes).toHaveAttribute('aria-disabled', 'true')
    expect(yes).toHaveTextContent('0')
  })

  it('shows a pen-test stage from the side column, its steps open', async () => {
    show()
    const stages = screen.getByRole('list', { name: 'Pen-test stages' })
    await userEvent.click(within(stages).getByRole('button', { name: /Test/ }))
    expect(rows()).toEqual(['pentest_4f_mobile'])
    expect(hash()).toBe('#g=pentest&st=4')
    // In the chain's own place the steps always show: its row is no toggle.
    expect(screen.queryByRole('button', { name: /Eleven roles/ })).toBeNull()
  })

  it('finds a step by its name with a search', async () => {
    show()
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search prompts' }), 'reporter')
    await waitFor(() => expect(rows()).toEqual(['pentest_6_report']))
  })

  it('opens a row in a dialog with its own link, steps through the list, and closes on Esc', async () => {
    show()
    await userEvent.click(screen.getByRole('link', { name: /Fix a CORS rule/ }))
    const dialog = screen.getByRole('dialog', { name: /Fix a CORS rule/ })
    expect(hash()).toBe('#fix_cors')
    // The list without the chain: fix, monitoring, write.
    expect(within(dialog).getByText('1 of 3')).toBeInTheDocument()
    expect(within(dialog).getByRole('row', { name: /Needs SecFlash/ })).toHaveTextContent('No')
    expect(within(dialog).getByRole('navigation', { name: 'Sections' })).toHaveTextContent(
      'Your job',
    )
    await userEvent.click(within(dialog).getByRole('button', { name: 'Next prompt' }))
    expect(screen.getByRole('dialog', { name: /Triage an alert/ })).toBeInTheDocument()
    expect(hash()).toBe('#monitoring_triage_alert')
    await userEvent.keyboard('{Escape}')
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(hash()).toBe('')
  })

  it('opens the prompt a hash names, and copies its MCP command by this install’s prompt name', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    show('/agent-prompts#pentest_1_scope')
    const dialog = screen.getByRole('dialog', { name: /Scope keeper/ })
    expect(within(dialog).getByText('Step 1 of the pen-test chain')).toBeInTheDocument()
    expect(within(dialog).getByText('1 of 3')).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'Previous prompt' })).toBeDisabled()
    // fireEvent: user-event swaps in a clipboard of its own.
    fireEvent.click(within(dialog).getByRole('button', { name: /Copy as MCP command/ }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('/mcp__secflash__pentest_1_scope'))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Copy prompt, Scope keeper' }))
    await waitFor(() => expect(writeText).toHaveBeenLastCalledWith(PROMPTS[0].text))
  })
})
