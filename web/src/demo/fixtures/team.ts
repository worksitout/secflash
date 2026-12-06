// The demo's teamwork on issues: the two people the demo has (by first name, never an email), who
// works the first few open issues, and a note or two on them. Changes are refused in the demo, so
// these are only read.
// Uses: nothing. Used by: demo/fixtures/findings, demo/routes.

export const PEOPLE_BY_NAME = [
  { id: 1, name: 'Alex' },
  { id: 2, name: 'Sam' },
]

/** Per worked issue, in order: the person it is assigned to and the notes on it (hours ago). */
export const WORKED = [
  { assignee: 1, notes: [{ by: 2, hours: 30, text: 'Needs a change in the nginx config.' }] },
  {
    assignee: 2,
    notes: [
      { by: 1, hours: 50, text: 'Asked the CDN team if they can add this header.' },
      { by: 2, hours: 5, text: 'Done on staging, goes live with Thursday’s release.' },
    ],
  },
  { assignee: 1, notes: [] },
]

export const nameOf = (id: number) => PEOPLE_BY_NAME.find((p) => p.id === id)?.name ?? ''
