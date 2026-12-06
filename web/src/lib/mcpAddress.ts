// Who can reach an MCP address: only this computer (localhost, 127.x, ::1), only the local network
// (10.x, 172.16-31.x, 192.168.x, link-local, 100.64/10, fc00::/7, *.local and other local names),
// or the internet (then plain http still gets a note). Gives the calm, exact note the MCP page shows:
// which clients can use the address and what claude.ai and the Claude app need instead.
// Uses: nothing. Used by: pages/mcp/AddressNote.

export type AddressReach = 'this-computer' | 'local-network' | 'internet'

const LOCAL_SUFFIXES = ['.local', '.lan', '.internal', '.home.arpa', '.intranet', '.corp']

function ipv4(host: string): number[] | null {
  const parts = host.split('.')
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p))) return null
  const nums = parts.map(Number)
  return nums.every((n) => n <= 255) ? nums : null
}

/** Where the host can be reached from. Hostnames that look public count as the internet. */
export function addressReach(url: string): AddressReach {
  let host: string
  try {
    host = new URL(url).hostname.toLowerCase()
  } catch {
    return 'internet'
  }
  host = host.replace(/^\[|\]$/g, '')
  if (host === 'localhost' || host.endsWith('.localhost') || host === '::1' || host === '::')
    return 'this-computer'
  const v4 = ipv4(host)
  if (v4) {
    const [a, b] = v4
    if (a === 127 || a === 0) return 'this-computer'
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168))
      return 'local-network'
    if ((a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127)) return 'local-network'
    return 'internet'
  }
  if (host.includes(':')) {
    // IPv6: unique local fc00::/7 and link-local fe80::/10 stay in the local network.
    if (/^f[cd]/.test(host) || /^fe[89ab]/.test(host)) return 'local-network'
    if (host.startsWith('::ffff:')) return addressReach(`http://${host.slice(7)}/`)
    return 'internet'
  }
  if (!host.includes('.') || LOCAL_SUFFIXES.some((s) => host.endsWith(s))) return 'local-network'
  return 'internet'
}

const CLAUDE_APPS =
  'claude.ai and the Claude app connect from the internet, so they need a public HTTPS address: set up your domain first.'

/** The note for an address, or null for a public https one (nothing to say). */
export function addressNote(url: string): string | null {
  let origin: string
  let https: boolean
  try {
    const u = new URL(url)
    origin = u.origin
    https = u.protocol === 'https:'
  } catch {
    return null
  }
  const reach = addressReach(url)
  if (reach === 'this-computer')
    return `${origin} can only be reached from this computer. Claude Code, Cursor and VS Code on this computer can use it. ${CLAUDE_APPS}`
  if (reach === 'local-network')
    return `${origin} can only be reached from this computer or your local network. Claude Code, Cursor and VS Code on a computer in that network can use it. ${CLAUDE_APPS}`
  if (!https)
    return `${origin} uses plain http, so sign-ins and tokens travel unencrypted. Claude Code, Cursor and VS Code can still use it. claude.ai and the Claude app need an HTTPS address: turn on HTTPS for your domain first.`
  return null
}
