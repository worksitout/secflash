// Tests for the MCP address note: this computer, the local network and plain http each get their
// own exact wording; a public https address gets none. Uses: vitest, lib/mcpAddress.
// Used by: `pnpm test`.
import { addressNote, addressReach } from './mcpAddress'

describe('addressReach', () => {
  it.each([
    ['http://localhost:3017/api/mcp', 'this-computer'],
    ['http://app.localhost/api/mcp', 'this-computer'],
    ['http://127.0.0.1:3007/api/mcp', 'this-computer'],
    ['http://127.5.6.7/api/mcp', 'this-computer'],
    ['http://[::1]:3007/api/mcp', 'this-computer'],
    ['https://localhost/api/mcp', 'this-computer'],
    ['http://10.0.0.5/api/mcp', 'local-network'],
    ['http://172.16.0.1/api/mcp', 'local-network'],
    ['http://172.31.255.1/api/mcp', 'local-network'],
    ['http://192.168.1.20:8080/api/mcp', 'local-network'],
    ['http://169.254.1.1/api/mcp', 'local-network'],
    ['http://100.101.102.103/api/mcp', 'local-network'],
    ['http://[fd12:3456::1]/api/mcp', 'local-network'],
    ['http://[fe80::1]/api/mcp', 'local-network'],
    ['http://secflash.local/api/mcp', 'local-network'],
    ['http://nas/api/mcp', 'local-network'],
    ['http://172.32.0.1/api/mcp', 'internet'],
    ['http://8.8.8.8/api/mcp', 'internet'],
    ['https://secflash.example.com/api/mcp', 'internet'],
    ['http://[2001:db8::1]/api/mcp', 'internet'],
  ])('%s is reachable from %s', (url, reach) => {
    expect(addressReach(url)).toBe(reach)
  })
})

describe('addressNote', () => {
  it('names this computer for localhost addresses', () => {
    expect(addressNote('http://localhost:3017/api/mcp')).toBe(
      'http://localhost:3017 can only be reached from this computer. Claude Code, Cursor and VS Code on this computer can use it. claude.ai and the Claude app connect from the internet, so they need a public HTTPS address: set up your domain first.',
    )
  })

  it('names the local network for private addresses', () => {
    const note = addressNote('http://192.168.1.20/api/mcp') ?? ''
    expect(note.startsWith('http://192.168.1.20 can only be reached from this computer or your local network.')).toBe(true)
    expect(note).toContain('on a computer in that network can use it')
    expect(note).toContain('need a public HTTPS address')
  })

  it('says plain http is unencrypted on a public address, calmly', () => {
    const note = addressNote('http://203.0.113.9/api/mcp') ?? ''
    expect(note).toContain('uses plain http')
    expect(note).toContain('can still use it')
    expect(note).not.toMatch(/only be reached/)
  })

  it('says nothing for a public https address or a broken one', () => {
    expect(addressNote('https://secflash.example.com/api/mcp')).toBeNull()
    expect(addressNote('not a url')).toBeNull()
  })
})
