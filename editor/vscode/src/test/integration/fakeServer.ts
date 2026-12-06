// A fake SecFlash MCP endpoint for the integration test: answers initialize and tools/call
// (check_file) with one canned finding on line 2, refuses a wrong token, and lists what it was
// sent at GET /calls so the test can see the path and text that arrived.
// Uses: node:http. Used by: src/test/integration/runTest.ts.

import * as http from 'node:http';

export const TEST_TOKEN = 'sfm_integration_test_token';
export const FINDING = {
  line: 2,
  code: 'SF-SEC-704',
  category: 'SQL built from request data',
  severity: 'critical',
  what: 'SQL is built from request data.',
  fix: 'Pass the value as a query parameter.',
  confidence: 'high',
};

export interface FakeServer {
  url: string;
  close(): Promise<void>;
}

export function startFakeServer(): Promise<FakeServer> {
  const calls: { path: string; content: string }[] = [];
  const server = http.createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/calls') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(calls));
      return;
    }
    if (req.method !== 'POST' || req.url !== '/api/mcp') {
      res.writeHead(404).end();
      return;
    }
    if (req.headers.authorization !== `Bearer ${TEST_TOKEN}`) {
      res.writeHead(401).end();
      return;
    }
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const msg = JSON.parse(body) as { id?: number; method: string; params?: { name?: string; arguments?: { path: string; content: string } } };
      if (msg.id === undefined) {
        res.writeHead(202).end();
        return;
      }
      let result: unknown;
      if (msg.method === 'initialize') {
        result = { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '0' } };
      } else if (msg.method === 'tools/call' && msg.params?.name === 'check_file') {
        const args = msg.params.arguments ?? { path: '', content: '' };
        calls.push({ path: args.path, content: args.content });
        const value = {
          path: args.path,
          language: 'typescript',
          in_scope: true,
          findings: [FINDING],
          checked_by: ["SecFlash's own rules"],
          opengrep: 'ran',
          complete: true,
          note: '',
        };
        result = { content: [{ type: 'text', text: JSON.stringify(value) }], structuredContent: value, isError: false };
      } else {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'unknown' } }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json', 'Mcp-Session-Id': 'fake-session' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as { port: number };
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}
