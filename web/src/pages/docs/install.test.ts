// Tests for the "Install" docs page: one path for a server and your own computer, the flags and
// the address it names are the ones install.sh has, the dev-only local switch is only ever
// named as something never to set, and the page stays under 1,000 words.
// Uses: content (start-here), install.sh (read as text), vitest. Used by: vitest.
/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { DOC_PAGES, pageStrings, pageWords } from './content'
import { INSTALL_PAGE } from './content/start-here'

const root = join(__dirname, '../../../..')
const installer = readFileSync(join(root, 'install.sh'), 'utf8')

function text(): string {
  return pageStrings(INSTALL_PAGE).join('\n')
}

/** The page's code blocks only, in the fixed field or in a body. */
function codeBlocks(): string {
  return INSTALL_PAGE.blocks
    .flatMap((b) => [b.code ?? '', ...(b.body ?? []).map((p) => ('code' in p ? p.code : ''))])
    .join('\n')
}

describe('install page', () => {
  it('is in the docs, and the old own-computer page is gone', () => {
    const ids = DOC_PAGES.map((p) => p.id)
    expect(ids).toContain('install')
    expect(ids).not.toContain('own-computer')
  })

  it('starts with one path for a server or your own computer', () => {
    const steps = INSTALL_PAGE.blocks.find((b) => b.id === 'steps')!
    expect(steps.steps![0]).toMatch(/a server or your own computer/)
    expect(steps.code).toContain('./install.sh')
  })

  it('names the flags and the address install.sh really has', () => {
    const t = text()
    for (const word of ['--local', '--server', 'secflash.localhost', ':8443']) {
      expect(t).toContain(word)
      expect(installer).toContain(word)
    }
    expect(installer).toContain('HTTPS_BIND="127.0.0.1:443"') // this computer only
  })

  it('never sets the dev-only switch, and says never to', () => {
    const blocks = codeBlocks()
    expect(blocks).not.toMatch(/SECFLASH_DEV_ALLOW_LOCAL/)
    expect(text()).toMatch(/SECFLASH_DEV_ALLOW_LOCAL/)
    expect(text()).toMatch(/Never set it/)
    // install.sh only ever names the switch to refuse it.
    const lines = installer.split('\n').filter((l) => l.includes('SECFLASH_DEV_ALLOW_LOCAL'))
    expect(lines.length).toBeGreaterThan(0)
    for (const line of lines) expect(line).toMatch(/grep|die/)
  })

  it('stays under 1,000 words', () => {
    expect(pageWords(INSTALL_PAGE)).toBeLessThan(1000)
  })
})
