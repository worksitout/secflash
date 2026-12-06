// Unit tests for the MCP client: the handshake and session id, JSON and event-stream replies, a
// forgotten session started again, and the token masked in every error. Uses a fake fetch.
// Uses: node:test, node:assert, ../../core/mcp. Used by: npm test (node --test).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { type FetchLike, mask, McpClient, McpError, sseMessages } from '../../core/mcp';

const TOKEN = 'sfm_secretToken123';

interface Seen {
  method: string;
  headers: Record<string, string>;
}

function fakeServer(opts: { sse?: boolean; toolResult?: unknown; status?: number; forgetOnce?: boolean } = {}) {
  const seen: Seen[] = [];
  let forget = opts.forgetOnce ?? false;
  const fetchFn: FetchLike = async (_url, init) => {
    const body = JSON.parse(init.body) as { id?: number; method: string };
    seen.push({ method: body.method, headers: init.headers });
    const reply = (status: number, text: string, type = 'application/json', sid?: string) => ({
      status,
      headers: { get: (n: string) => (n === 'content-type' ? type : n === 'mcp-session-id' ? sid ?? null : null) },
      text: async () => text,
    });
    if (opts.status) return reply(opts.status, `bad ${init.headers.Authorization}`);
    if (body.method === 'initialize') {
      return reply(200, JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { protocolVersion: '2025-06-18' } }), 'application/json', 'sess-1');
    }
    if (body.method === 'notifications/initialized') return reply(202, '');
    if (forget) {
      forget = false;
      return reply(404, 'session gone');
    }
    const msg = { jsonrpc: '2.0', id: body.id, result: opts.toolResult };
    if (opts.sse) return reply(200, `event: message\ndata: ${JSON.stringify(msg)}\n\n`, 'text/event-stream');
    return reply(200, JSON.stringify(msg));
  };
  return { seen, fetchFn };
}

test('mask hides the token and anything shaped like one', () => {
  assert.equal(mask(`a ${TOKEN} b sfm_other_1`, TOKEN), 'a sfm_**** b sfm_****');
});

test('initialize, then tools/call with the session id and protocol version', async () => {
  const { seen, fetchFn } = fakeServer({ toolResult: { structuredContent: { findings: [] }, content: [] } });
  const c = new McpClient('https://s.example/api/mcp', TOKEN, fetchFn);
  const data = await c.callOk('check_file', { path: 'a.ts', content: 'x' });
  assert.deepEqual(data, { findings: [] });
  assert.deepEqual(seen.map((s) => s.method), ['initialize', 'notifications/initialized', 'tools/call']);
  assert.equal(seen[2].headers['Mcp-Session-Id'], 'sess-1');
  assert.equal(seen[2].headers['MCP-Protocol-Version'], '2025-06-18');
  assert.equal(seen[2].headers.Authorization, `Bearer ${TOKEN}`);
  await c.callOk('check_file', { path: 'a.ts', content: 'y' });
  assert.equal(seen.filter((s) => s.method === 'initialize').length, 1);
});

test('an event-stream reply and a text-only reply are read', async () => {
  const { fetchFn } = fakeServer({ sse: true, toolResult: { content: [{ type: 'text', text: '{"findings":[1]}' }] } });
  const c = new McpClient('https://s.example/api/mcp', TOKEN, fetchFn);
  assert.deepEqual(await c.callOk('check_file', {}), { findings: [1] });
});

test('a structured {result: x} wrapper is unwrapped', async () => {
  const { fetchFn } = fakeServer({ toolResult: { structuredContent: { result: { a: 1 } } } });
  const c = new McpClient('https://s.example/api/mcp', TOKEN, fetchFn);
  assert.deepEqual(await c.callOk('t', {}), { a: 1 });
});

test('a tool refusal is refused, or denied when the token may not', async () => {
  const limit = fakeServer({ toolResult: { isError: true, content: [{ type: 'text', text: 'This token checked files 30 times in the last minute.' }] } });
  await assert.rejects(new McpClient('https://s/api/mcp', TOKEN, limit.fetchFn).callOk('check_file', {}), (e: McpError) => e.kind === 'refused');
  const denied = fakeServer({ toolResult: { isError: true, content: [{ type: 'text', text: "This token isn't allowed to use check_file." }] } });
  await assert.rejects(new McpClient('https://s/api/mcp', TOKEN, denied.fetchFn).callOk('check_file', {}), (e: McpError) => e.kind === 'denied');
});

test('401 is denied, 502 unreachable, and neither message holds the token', async () => {
  for (const [status, kind] of [[401, 'denied'], [502, 'unreachable']] as const) {
    const { fetchFn } = fakeServer({ status });
    await assert.rejects(new McpClient('https://s/api/mcp', TOKEN, fetchFn).callOk('t', {}), (e: McpError) => {
      assert.equal(e.kind, kind);
      assert.ok(!e.message.includes(TOKEN));
      return true;
    });
  }
});

test('a network failure is unreachable and masked', async () => {
  const fetchFn: FetchLike = async () => {
    throw new Error(`connect ECONNREFUSED with ${TOKEN}`);
  };
  await assert.rejects(new McpClient('https://s/api/mcp', TOKEN, fetchFn).callOk('t', {}), (e: McpError) => {
    assert.equal(e.kind, 'unreachable');
    assert.ok(!e.message.includes(TOKEN));
    return true;
  });
});

test('a forgotten session is started again once', async () => {
  const { seen, fetchFn } = fakeServer({ forgetOnce: true, toolResult: { structuredContent: { ok: 1 } } });
  const c = new McpClient('https://s/api/mcp', TOKEN, fetchFn);
  assert.deepEqual(await c.callOk('t', {}), { ok: 1 });
  assert.equal(seen.filter((s) => s.method === 'initialize').length, 2);
});

test('sseMessages skips non-JSON events', () => {
  assert.deepEqual(sseMessages('data: nope\n\ndata: {"a":1}\n\n'), [{ a: 1 }]);
});
