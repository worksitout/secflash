// Starts the integration test: a fake SecFlash server, a temporary workspace with one TypeScript
// file, then a real VS Code (downloaded by @vscode/test-electron into .vscode-test) with only this
// add-on, running ./suite. Heavy: run it by hand with npm run test:integration, not in unit tests.
// Uses: @vscode/test-electron, node:fs/os/path, ./fakeServer. Used by: npm run test:integration.

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { runTests } from '@vscode/test-electron';
import { startFakeServer } from './fakeServer';

async function main(): Promise<void> {
  const server = await startFakeServer();
  const workspace = mkdtempSync(path.join(tmpdir(), 'secflash-ws-'));
  const userData = mkdtempSync(path.join(tmpdir(), 'secflash-user-'));
  writeFileSync(path.join(workspace, 'app.ts'), 'export const a = 1;\n');
  try {
    await runTests({
      extensionDevelopmentPath: path.resolve(__dirname, '../../..'),
      extensionTestsPath: path.resolve(__dirname, './suite'),
      launchArgs: [workspace, '--disable-extensions', '--disable-workspace-trust', '--user-data-dir', userData],
      extensionTestsEnv: { SECFLASH_TEST_URL: server.url },
    });
  } finally {
    await server.close();
    rmSync(workspace, { recursive: true, force: true });
    rmSync(userData, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('Integration test failed:', err instanceof Error ? err.message : err);
  process.exit(1);
});
