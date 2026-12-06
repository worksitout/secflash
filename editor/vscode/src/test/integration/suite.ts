// The integration test inside VS Code: points the add-on at the fake server, sets the token, edits
// and saves app.ts, then expects the SecFlash underline on line 2 with its code, severity, hover
// and "Fix with my agent" quick fix, and that the fake server got the relative path and the text.
// Uses: vscode, node:assert, ./fakeServer (constants). Used by: runTest.ts through @vscode/test-electron.

import assert from 'node:assert/strict';
import * as vscode from 'vscode';
import { FINDING, TEST_TOKEN } from './fakeServer';

async function until<T>(what: string, get: () => T | undefined, ms = 20_000): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    const v = get();
    if (v !== undefined) return v;
    if (Date.now() > end) throw new Error(`Timed out waiting for ${what}.`);
    await new Promise((r) => setTimeout(r, 200));
  }
}

export async function run(): Promise<void> {
  const url = process.env.SECFLASH_TEST_URL;
  assert.ok(url, 'SECFLASH_TEST_URL is set by runTest.ts');
  const ext = vscode.extensions.getExtension('secflash.secflash');
  assert.ok(ext, 'the add-on is loaded');
  await ext.activate();

  await vscode.workspace.getConfiguration('secflash').update('serverUrl', url, vscode.ConfigurationTarget.Global);
  await vscode.commands.executeCommand('secflash.setToken', TEST_TOKEN);

  const folder = vscode.workspace.workspaceFolders?.[0];
  assert.ok(folder, 'the test workspace is open');
  const uri = vscode.Uri.joinPath(folder.uri, 'app.ts');
  const doc = await vscode.workspace.openTextDocument(uri);
  const editor = await vscode.window.showTextDocument(doc);
  await editor.edit((e) => e.insert(new vscode.Position(1, 0), 'const q = `SELECT * FROM t WHERE id = ${req.query.id}`;\n'));
  assert.ok(await doc.save(), 'the file saved');

  const diags = await until('the SecFlash diagnostic', () => {
    const ours = vscode.languages.getDiagnostics(uri).filter((d) => d.source === 'SecFlash');
    return ours.length ? ours : undefined;
  });
  assert.equal(diags.length, 1);
  const d = diags[0];
  assert.equal(d.message, FINDING.what);
  assert.equal(d.code, FINDING.code);
  assert.equal(d.severity, vscode.DiagnosticSeverity.Error);
  assert.equal(d.range.start.line, FINDING.line - 1);

  const calls = (await (await fetch(`${url}/calls`)).json()) as { path: string; content: string }[];
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, 'app.ts');
  assert.match(calls[0].content, /SELECT \* FROM t/);

  const hovers = await vscode.commands.executeCommand<vscode.Hover[]>('vscode.executeHoverProvider', uri, d.range.start);
  const hoverText = hovers
    .flatMap((h) => h.contents)
    .map((c) => (typeof c === 'string' ? c : c.value))
    .join('\n')
    .replace(/\\(.)/g, '$1'); // the hover escapes Markdown characters such as "." and "-"
  assert.ok(hoverText.includes(FINDING.fix), 'the hover shows the fix; got: ' + JSON.stringify(hoverText));
  assert.ok(!hoverText.includes('&nbsp;'), 'the hover keeps normal spaces so long text wraps');

  const actions = await vscode.commands.executeCommand<vscode.CodeAction[]>('vscode.executeCodeActionProvider', uri, d.range);
  assert.ok(actions.some((a) => a.title === 'Fix with my agent'), 'the quick fix is offered');
}
