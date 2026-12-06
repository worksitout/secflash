// Puts the demo's fake API in front of window.fetch, so the real pages run on made-up data with no
// server, and stops plain links that would need one (exports) or that go to the demo's made-up
// GitHub repos. Only the demo build loads this file (main.tsx, MODE 'demo').
// Uses: demo/answer, demo/routes, sonner. Used by: src/main.tsx.
import { toast } from 'sonner'
import { DEMO_REFUSAL, makeAnswer } from './answer'
import { ROUTES } from './routes'

const NOWHERE = /^\/api\/|github\.com\/harborgoods-example/

export function blockServerLinks() {
  document.addEventListener(
    'click',
    (event) => {
      const link = (event.target as Element | null)?.closest?.('a')
      if (!link || !NOWHERE.test(link.getAttribute('href') ?? '')) return
      event.preventDefault()
      toast.info(DEMO_REFUSAL)
    },
    true,
  )
}

export function installDemo() {
  const answer = makeAnswer(ROUTES)
  const real = window.fetch.bind(window)
  window.fetch = async (input, init) => {
    const request = new Request(input, init)
    const url = new URL(request.url)
    return url.pathname.startsWith('/api/') ? answer(request.method, url) : real(input, init)
  }
  blockServerLinks()
}
