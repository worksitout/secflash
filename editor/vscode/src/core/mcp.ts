// A small MCP client for SecFlash's /api/mcp: JSON-RPC over streamable HTTP with a bearer token.
// Sends initialize (keeping the Mcp-Session-Id a server hands out), then tools/call, and reads the
// reply as plain JSON or as a server-sent event stream. The token is masked in every error.
// Uses: the global fetch (passed in, so tests can fake it). Ported from cli/secflash_cli/mcp.py.
// Used by: src/checker.ts, src/test/unit/mcp.test.ts.

export const PROTOCOL_VERSION = '2025-11-25';
const TOKEN_SHAPE = /sfm_[A-Za-z0-9_-]+/g;
// Words in SecFlash's refusals that mean the token itself may not make the call.
const NOT_ALLOWED = ["isn't allowed to use", 'is read-only', 'admins only', 'denied this request'];
const TIMEOUT_MS = 45_000; // check_file waits up to 20 s for its Opengrep part
const SESSION_GONE = 'SecFlash ended the session.';

export type FetchLike = (url: string, init: {
  method: string;
  headers: Record<string, string>;
  body: string;
  signal?: AbortSignal;
}) => Promise<{
  status: number;
  headers: { get(name: string): string | null };
  text(): Promise<string>;
}>;

/** text with the token (and anything shaped like an sfm_ token) replaced by sfm_****. */
export function mask(text: string, token = ''): string {
  let out = text;
  if (token) out = out.split(token).join('sfm_****');
  return out.replace(TOKEN_SHAPE, 'sfm_****');
}

/** Why a call failed. unreachable: network, time-out or a server error (worth trying again).
 * denied: the token was refused or may not make the call. refused: the tool said no (its reason
 * is the message). protocol: an answer this client doesn't understand. */
export type McpErrorKind = 'unreachable' | 'denied' | 'refused' | 'protocol';

export class McpError extends Error {
  constructor(message: string, readonly kind: McpErrorKind) {
    super(message);
    this.name = 'McpError';
  }
}

export interface ToolResult {
  ok: boolean;
  data: unknown;
  text: string;
}

export function isDenied(text: string): boolean {
  return NOT_ALLOWED.some((w) => text.includes(w));
}

/** The JSON messages in a server-sent event stream (the data lines of each event). */
export function sseMessages(text: string): unknown[] {
  const out: unknown[] = [];
  let data: string[] = [];
  for (const line of [...text.split(/\r?\n/), '']) {
    if (!line.trim()) {
      if (data.length) {
        try {
          out.push(JSON.parse(data.join('\n')));
        } catch {
          // a non-JSON event is skipped
        }
        data = [];
      }
      continue;
    }
    if (line.startsWith('data:')) data.push(line.slice(5).replace(/^ /, ''));
  }
  return out;
}

type Message = { id?: unknown; result?: unknown; error?: { message?: string } | null };

export class McpClient {
  private sessionId: string | null = null;
  private protocol: string | null = null;
  private nextId = 0;
  private ready: Promise<void> | null = null;

  constructor(
    readonly endpoint: string,
    private readonly token: string,
    private readonly fetchFn: FetchLike,
    private readonly clientVersion = '0.1.0',
  ) {}

  private headers(): Record<string, string> {
    const h: Record<string, string> = {
      Accept: 'application/json, text/event-stream',
      'Content-Type': 'application/json',
      Authorization: `Bearer ${this.token}`,
    };
    if (this.sessionId) h['Mcp-Session-Id'] = this.sessionId;
    if (this.protocol) h['MCP-Protocol-Version'] = this.protocol;
    return h;
  }

  private async post(body: object): Promise<{ status: number; type: string; text: string }> {
    let r;
    try {
      r = await this.fetchFn(this.endpoint, {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch (exc) {
      const why = exc instanceof Error ? exc.message : String(exc);
      throw new McpError(mask(`Can't reach SecFlash at ${this.endpoint}: ${why}`, this.token), 'unreachable');
    }
    const text = await r.text().catch(() => '');
    if (r.status === 401 || r.status === 403) {
      throw new McpError(
        'SecFlash refused the token (wrong, revoked or expired). Make a new one in SecFlash, MCP, ' +
          'Tokens, then run SecFlash: Set token.',
        'denied',
      );
    }
    if (r.status === 404 && this.sessionId) {
      // The server forgot the session: start a new one on the next call.
      this.sessionId = null;
      this.ready = null;
      throw new McpError(SESSION_GONE, 'unreachable');
    }
    if (r.status === 404) {
      throw new McpError(`No MCP server at ${this.endpoint}. Check secflash.serverUrl.`, 'unreachable');
    }
    if (r.status >= 400) {
      throw new McpError(
        mask(`SecFlash answered ${r.status}: ${text.slice(0, 300)}`, this.token),
        r.status >= 500 || r.status === 429 ? 'unreachable' : 'protocol',
      );
    }
    const sid = r.headers.get('mcp-session-id');
    if (sid) this.sessionId = sid;
    return { status: r.status, type: r.headers.get('content-type') || '', text };
  }

  private async request(method: string, params: object): Promise<unknown> {
    const id = ++this.nextId;
    const r = await this.post({ jsonrpc: '2.0', id, method, params });
    const msg = reply(r.type, r.text, id);
    if (!msg) throw new McpError(`SecFlash sent no answer to ${method}.`, 'protocol');
    if (msg.error) {
      throw new McpError(mask(`SecFlash: ${msg.error.message ?? JSON.stringify(msg.error)}`, this.token), 'protocol');
    }
    return msg.result;
  }

  /** The initialize handshake, done once per session. */
  initialize(): Promise<void> {
    if (!this.ready) {
      this.ready = (async () => {
        const result = (await this.request('initialize', {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: {},
          clientInfo: { name: 'secflash-vscode', version: this.clientVersion },
        })) as { protocolVersion?: string } | null;
        this.protocol = String(result?.protocolVersion || PROTOCOL_VERSION);
        // A notification: no id, no answer to wait for (202 or an empty body).
        await this.post({ jsonrpc: '2.0', method: 'notifications/initialized' });
      })();
      this.ready.catch(() => {
        this.ready = null;
      });
    }
    return this.ready;
  }

  /** Call a tool. A refusal comes back as ok false with SecFlash's reason as text. A session the
   * server has forgotten is started again once. */
  async call(tool: string, args: object): Promise<ToolResult> {
    try {
      return await this.callOnce(tool, args);
    } catch (exc) {
      if (exc instanceof McpError && exc.message === SESSION_GONE) return this.callOnce(tool, args);
      throw exc;
    }
  }

  private async callOnce(tool: string, args: object): Promise<ToolResult> {
    await this.initialize();
    const result = (await this.request('tools/call', { name: tool, arguments: args })) as {
      content?: { type?: string; text?: string }[];
      isError?: boolean;
      structuredContent?: unknown;
    } | null;
    if (!result || typeof result !== 'object') {
      throw new McpError(`SecFlash sent an answer to ${tool} this add-on doesn't understand.`, 'protocol');
    }
    const text = mask(
      (result.content || []).filter((c) => c?.type === 'text').map((c) => c.text || '').join(''),
      this.token,
    );
    if (result.isError) return { ok: false, data: null, text };
    let data: unknown = result.structuredContent;
    if (data && typeof data === 'object' && Object.keys(data).length === 1 && 'result' in data) {
      data = (data as { result: unknown }).result; // a tool returning a non-object is wrapped this way
    }
    if (data === undefined || data === null) {
      try {
        data = JSON.parse(text);
      } catch {
        data = text;
      }
    }
    return { ok: true, data, text };
  }

  /** Call a tool and return its value; a refusal throws McpError (denied when the token may not). */
  async callOk(tool: string, args: object): Promise<unknown> {
    const out = await this.call(tool, args);
    if (!out.ok) throw new McpError(out.text || `${tool} failed.`, isDenied(out.text) ? 'denied' : 'refused');
    return out.data;
  }
}

/** The JSON-RPC answer with this id, from a JSON body or an event stream. */
function reply(type: string, text: string, id: number): Message | null {
  if (!text.trim()) return null;
  let messages: unknown[];
  if (type.includes('text/event-stream')) {
    messages = sseMessages(text);
  } else {
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      throw new McpError("SecFlash sent something that isn't JSON. Check secflash.serverUrl.", 'protocol');
    }
    messages = Array.isArray(body) ? body : [body];
  }
  for (const m of messages) {
    if (m && typeof m === 'object' && (m as Message).id === id && ('result' in m || 'error' in m)) {
      return m as Message;
    }
  }
  return null;
}
