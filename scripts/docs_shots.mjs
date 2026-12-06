// Takes every docs screenshot from the demo build: builds the demo once, serves web/dist-demo from a
// tiny static server on 127.0.0.1, and drives one headless Chrome over its DevTools protocol (no
// Playwright, no npm dependency) to shoot each entry of web/src/pages/docs/shots.json in light and
// dark into web/public/docs/shots/<id>.<theme>.webp.
// Uses: Node 22 (http, fs, child_process, global WebSocket), Chrome or Chromium, npm (build:demo).
// Used by: maintainers, by hand: `node scripts/docs_shots.mjs` (see docs/development.md).
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { extname, join, normalize, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(fileURLToPath(import.meta.url), '..', '..')
const WEB = join(ROOT, 'web')
const DIST = join(WEB, 'dist-demo')
const LIST = join(WEB, 'src', 'pages', 'docs', 'shots.json')
const BASE = '/demo/'
const THEMES = ['light', 'dark']
const SCALE = 2
const QUALITY = 88

const args = process.argv.slice(2)
const flag = (name) => args.includes(name)
const value = (name) => {
  const i = args.indexOf(name)
  return i >= 0 ? args[i + 1] : undefined
}

if (flag('--help')) {
  console.log(`node scripts/docs_shots.mjs [--only id,id] [--theme light|dark] [--skip-build] [--out dir]

Builds the demo (npm run build:demo in web/), then shoots every entry of
web/src/pages/docs/shots.json in light and dark into web/public/docs/shots/.
  --only        shoot only these ids
  --theme       shoot only this theme
  --skip-build  reuse web/dist-demo from an earlier build
  --out         write somewhere else (for trying a new entry)
Chrome comes from CHROME_PATH, else the usual install places.`)
  process.exit(0)
}

const OUT = resolve(value('--out') ?? join(WEB, 'public', 'docs', 'shots'))

function chromePath() {
  if (process.env.CHROME_PATH) return process.env.CHROME_PATH
  const places =
    process.platform === 'win32'
      ? [
          'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
          'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
        ]
      : process.platform === 'darwin'
        ? ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome']
        : [
            '/usr/bin/chromium',
            '/usr/bin/chromium-browser',
            '/usr/bin/google-chrome',
            '/usr/bin/google-chrome-stable',
          ]
  const found = places.find((p) => existsSync(p))
  if (!found) throw new Error('No Chrome found: set CHROME_PATH to chrome or chromium.')
  return found
}

function run(cmd, cmdArgs, cwd) {
  return new Promise((ok, fail) => {
    const child = spawn(cmd, cmdArgs, {
      cwd,
      stdio: 'inherit',
      shell: process.platform === 'win32',
    })
    child.on('exit', (code) => (code === 0 ? ok() : fail(new Error(`${cmd} exited with ${code}`))))
  })
}

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain',
}

/** Serves dist-demo under /demo/; any path that isn't a file gets index.html (the SPA's routes). */
function serve() {
  const server = createServer((req, res) => {
    const path = decodeURIComponent(new URL(req.url ?? '/', 'http://x').pathname)
    if (!path.startsWith(BASE)) {
      res.writeHead(404).end()
      return
    }
    const wanted = normalize(join(DIST, path.slice(BASE.length)))
    const inside = wanted.startsWith(DIST + sep)
    const file = inside && existsSync(wanted) && extname(wanted) ? wanted : join(DIST, 'index.html')
    res.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream' })
    res.end(readFileSync(file))
  })
  return new Promise((ok) => server.listen(0, '127.0.0.1', () => ok(server)))
}

const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms))

/** Starts one headless Chrome with a throwaway profile and waits for its DevTools port. */
async function launch() {
  const profile = mkdtempSync(join(tmpdir(), 'secflash-shots-'))
  const chrome = spawn(
    chromePath(),
    [
      '--headless=new',
      '--disable-gpu',
      '--hide-scrollbars',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-extensions',
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-sync',
      '--mute-audio',
      '--remote-debugging-address=127.0.0.1',
      '--remote-debugging-port=0',
      `--user-data-dir=${profile}`,
      'about:blank',
    ],
    { stdio: 'ignore' },
  )
  const portFile = join(profile, 'DevToolsActivePort')
  for (let i = 0; i < 100 && !existsSync(portFile); i++) await sleep(100)
  if (!existsSync(portFile)) throw new Error('Chrome did not start its DevTools port.')
  const port = Number(readFileSync(portFile, 'utf8').split('\n')[0])
  const stop = async () => {
    chrome.kill()
    await new Promise((ok) => (chrome.exitCode !== null ? ok() : chrome.once('exit', ok)))
    for (let i = 0; i < 10; i++) {
      try {
        rmSync(profile, { recursive: true, force: true })
        return
      } catch {
        await sleep(300)
      }
    }
  }
  return { port, stop }
}

/** One page target and a DevTools session on it. */
async function openPage(port) {
  const target = await (
    await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })
  ).json()
  const ws = new WebSocket(target.webSocketDebuggerUrl)
  await new Promise((ok, fail) => {
    ws.onopen = ok
    ws.onerror = fail
  })
  let next = 0
  const waiting = new Map()
  ws.onmessage = (event) => {
    const msg = JSON.parse(String(event.data))
    if (msg.id === undefined || !waiting.has(msg.id)) return
    const { ok, fail } = waiting.get(msg.id)
    waiting.delete(msg.id)
    if (msg.error) fail(new Error(msg.error.message))
    else ok(msg.result)
  }
  const send = (method, params = {}) =>
    new Promise((ok, fail) => {
      const id = ++next
      waiting.set(id, { ok, fail })
      ws.send(JSON.stringify({ id, method, params }))
    })
  const evaluate = async (expression) => {
    const out = await send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    })
    if (out.exceptionDetails)
      throw new Error(out.exceptionDetails.exception?.description ?? expression)
    return out.result.value
  }
  const close = async () => {
    ws.close()
    await fetch(`http://127.0.0.1:${port}/json/close/${target.id}`)
  }
  return { send, evaluate, close }
}

/** Waits until the selector is on the page and no loading skeleton is left. */
async function waitFor(page, selector, what) {
  const probe = `(() => {
    const el = document.querySelector(${JSON.stringify(selector)})
    return !!el && !document.querySelector('[data-slot="skeleton"], .animate-pulse')
  })()`
  for (let i = 0; i < 100; i++) {
    if (await page.evaluate(probe)) return
    await sleep(100)
  }
  throw new Error(`${what}: "${selector}" never showed up`)
}

/** Clicks a selector, or the first button, link, tab or menu item whose text is exactly this. A
 * real click event, so SVG parts (the Visuals marks) take it too. */
function clickScript(step) {
  return `(() => {
    const want = ${JSON.stringify(step.clickText ?? null)}
    // An open pop-up comes first: the page behind it can have a button with the same name.
    const scope = [...document.querySelectorAll('[role=dialog]')].pop() ?? document
    const el = want === null
      ? document.querySelector(${JSON.stringify(step.click ?? '')})
      : [...scope.querySelectorAll('button, a, [role=tab], [role=menuitem], [role=option], label')]
          .find((e) => e.textContent.trim() === want)
    if (!el) return 'missing'
    el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, view: window }))
  })()`
}

/** The shot's crop: the box around every clip part, plus pad, cut at maxHeight and kept inside the
 * window; `height` instead runs that far down from the box's top. A part is a selector, or
 * { selector | text, closest?, up? }: the element (or the one whose own text is exactly that),
 * then its closest ancestor matching `closest`, then `up` parents more.
 * Returns the missing part when one isn't found. */
function clipScript(shot) {
  const parts = [shot.clip ?? 'body'].flat()
  return `(() => {
    const own = (e) => [...e.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent).join('').trim()
    const find = (part) => {
      if (typeof part === 'string') return document.querySelector(part)
      let hit = part.selector
        ? document.querySelector(part.selector)
        : [...document.querySelectorAll('body *')].find((e) => own(e) === part.text)
      if (hit && part.closest) hit = hit.closest(part.closest)
      for (let i = 0; hit && i < (part.up ?? 0); i++) hit = hit.parentElement
      return hit
    }
    const rects = []
    for (const part of ${JSON.stringify(parts)}) {
      const el = find(part)
      if (!el) return JSON.stringify(part)
      rects.push(el.getBoundingClientRect())
    }
    const pad = ${Number(shot.pad ?? 0)}
    const x = Math.max(0, Math.min(...rects.map((r) => r.left)) - pad)
    const y = Math.max(0, Math.min(...rects.map((r) => r.top)) - pad)
    const right = Math.min(innerWidth, Math.max(...rects.map((r) => r.right)) + pad)
    const height = ${Number(shot.height ?? 0)}
    const end = height ? y + height : Math.max(...rects.map((r) => r.bottom)) + pad
    const bottom = Math.min(innerHeight, end, y + ${Number(shot.maxHeight ?? 1e6)})
    return { x, y, width: right - x, height: bottom - y, scale: 1 }
  })()`
}

// Hides the demo's "made-up data" bar, the toasts and motion, and keeps the caret out of the shot.
// A pop-up's backdrop takes the card colour, so its rounded corners blend into the docs page.
const SHOT_CSS = `
  :root { --top-bars: 0px !important; }
  #root { padding-top: 0 !important; }
  [data-top-bar], [data-sonner-toaster] { display: none !important; }
  .sf-dialog-overlay { background: var(--card) !important; }
  *, *::before, *::after { transition: none !important; animation: none !important; caret-color: transparent !important; }
`

// Text the demo must never show: an email that isn't on a .example domain, or a key-shaped value.
const LEAKS = String.raw`/[A-Za-z0-9._%+-]+@(?![A-Za-z0-9.-]*\.example\b)[A-Za-z0-9-]+\.[A-Za-z0-9.-]+|\b(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[bp]-[A-Za-z0-9-]{10,})/`

async function shoot(port, origin, shot, theme) {
  const page = await openPage(port)
  try {
    const [width, height] = shot.window
    await page.send('Page.enable')
    await page.send('Runtime.enable')
    await page.send('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: SCALE,
      mobile: false,
    })
    await page.send('Emulation.setEmulatedMedia', {
      features: [{ name: 'prefers-color-scheme', value: theme }],
    })
    await page.send('Page.addScriptToEvaluateOnNewDocument', {
      source: `try { localStorage.clear(); localStorage.setItem('secflash-theme', '${theme}') } catch {}`,
    })
    await page.send('Page.navigate', { url: origin + BASE + shot.route.replace(/^\//, '') })
    await waitFor(page, shot.wait, shot.id)
    for (const step of shot.steps ?? []) {
      if (step.click || step.clickText) {
        if ((await page.evaluate(clickScript(step))) === 'missing')
          throw new Error(`${shot.id}: nothing to click for ${JSON.stringify(step)}`)
      }
      if (step.wait) await waitFor(page, step.wait, shot.id)
      await sleep(step.pause ?? 250)
    }
    await page.evaluate(`(() => {
      const style = document.createElement('style')
      style.textContent = ${JSON.stringify(SHOT_CSS)}
      document.head.append(style)
      document.activeElement?.blur?.()
      return document.fonts.ready.then(() => true)
    })()`)
    await sleep(400)
    const leak = await page.evaluate(`(document.body.innerText.match(${LEAKS}) || [null])[0]`)
    if (leak)
      throw new Error(`${shot.id}: the page shows "${leak}", which must not be in a docs shot`)
    const clip = await page.evaluate(clipScript(shot))
    if (typeof clip === 'string')
      throw new Error(`${shot.id}: nothing on the page for clip ${clip}`)
    const { data } = await page.send('Page.captureScreenshot', {
      format: 'webp',
      quality: QUALITY,
      clip,
    })
    const file = join(OUT, `${shot.id}.${theme}.webp`)
    writeFileSync(file, Buffer.from(data, 'base64'))
    const kb = Math.round(Buffer.from(data, 'base64').length / 1024)
    console.log(
      `  ${shot.id}.${theme}.webp  ${Math.round(clip.width)}x${Math.round(clip.height)}  ${kb} KB`,
    )
    if (kb > 250) console.warn(`  ${shot.id}.${theme}: over 250 KB, crop it tighter`)
  } catch (error) {
    // Keep what the page looked like, so a broken entry can be fixed without guessing.
    const { data } = await page.send('Page.captureScreenshot', { format: 'png' }).catch(() => ({}))
    if (data)
      writeFileSync(join(OUT, `${shot.id}.${theme}.failed.png`), Buffer.from(data, 'base64'))
    const where = await page
      .evaluate(
        `location.href + ' ' + (document.getElementById('root')?.innerHTML.length ?? 'no root')`,
      )
      .catch(() => '')
    throw new Error(`${error.message} (at ${where})`)
  } finally {
    await page.close()
  }
}

async function main() {
  const { shots } = JSON.parse(readFileSync(LIST, 'utf8'))
  const only = value('--only')?.split(',')
  const themes = value('--theme') ? [value('--theme')] : THEMES
  const picked = only ? shots.filter((s) => only.includes(s.id)) : shots
  if (only && picked.length !== only.length) throw new Error(`Unknown id in --only ${only}`)
  if (!flag('--skip-build') || !existsSync(join(DIST, 'index.html'))) {
    await run('npm', ['run', 'build:demo'], WEB)
  }
  mkdirSync(OUT, { recursive: true })
  const server = await serve()
  const origin = `http://127.0.0.1:${server.address().port}`
  const chrome = await launch()
  let failed = 0
  try {
    for (const shot of picked) {
      for (const theme of themes) {
        try {
          await shoot(chrome.port, origin, shot, theme)
        } catch (error) {
          failed++
          console.error(`  FAILED ${shot.id}.${theme}: ${error.message}`)
        }
      }
    }
  } finally {
    await chrome.stop()
    server.close()
  }
  console.log(`${picked.length * themes.length - failed} shots written to ${OUT}`)
  if (failed) process.exit(1)
}

main().catch((error) => {
  console.error(error)
  process.exit(1)
})
