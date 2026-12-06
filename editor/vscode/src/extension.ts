// The SecFlash add-on's entry point: on each save of a source file it sends the file to the
// server's check_file tool (through CheckRunner's pause, cache and rate limit) and shows the
// findings; it registers the commands, keeps the token in VS Code's secret storage (never in
// settings or logs) and drives the status bar item. Sign in opens SecFlash in the browser and
// gets the token from there (./core/device); Set token is the manual way. Without a token, the
// first start asks once whether to sign in.
// Uses: vscode, node:os, ./core (device, files, findings, mcp, request, runner), ./diagnostics,
// ./status, ./agent.
// Used by: VS Code (package.json "main"), src/test/integration.

import { hostname } from 'node:os';
import * as vscode from 'vscode';
import { sendToAgent } from './agent';
import { baseOf, realWaiting, SignInError, start as startSignIn, waitForToken } from './core/device';
import { endpointOf, excluded, isSource, skipReason } from './core/files';
import { type Finding, parseAnswer } from './core/findings';
import { type FetchLike, mask, McpClient } from './core/mcp';
import { buildRequest } from './core/request';
import { CheckRunner, type Job } from './core/runner';
import { Findings } from './diagnostics';
import { Status } from './status';

const TOKEN_KEY = 'secflash.token';
const ASKED_KEY = 'secflash.askedToSignIn'; // the first-start question is asked once

function config(scope?: vscode.Uri): vscode.WorkspaceConfiguration {
  return vscode.workspace.getConfiguration('secflash', scope);
}

/** The job for a document, or why it isn't sent. */
function jobFor(doc: vscode.TextDocument): Job | string {
  if (doc.uri.scheme !== 'file') return 'Only files saved on this computer are checked.';
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  if (!folder) return 'Only files inside an open workspace folder are checked.';
  const rel = vscode.workspace.asRelativePath(doc.uri, false).replace(/\\/g, '/');
  if (!isSource(rel)) return 'SecFlash checks source files only.';
  const cfg = config(doc.uri);
  if (excluded(rel, cfg.get<string[]>('exclude', []))) return 'This file matches SecFlash: Exclude.';
  const text = doc.getText();
  const skip = skipReason(text);
  if (skip) return `This file is ${skip}, so it isn't sent.`;
  const appId = cfg.get<number | null>('appId', null);
  return { key: doc.uri.toString(), path: rel, content: text, appId: Number.isInteger(appId) ? appId : null };
}

function openDoc(key: string): vscode.TextDocument | undefined {
  return vscode.workspace.textDocuments.find((d) => d.uri.toString() === key);
}

export function activate(context: vscode.ExtensionContext): void {
  const findings = new Findings();
  const status = new Status();
  const version = String(context.extension.packageJSON.version || '0.0.0');
  const fetchFn: FetchLike = (url, init) => fetch(url, init);
  let token = '';
  let client: McpClient | null = null;
  let note = '';

  const setupProblem = (): string => {
    const ep = endpointOf(config().get<string>('serverUrl', ''));
    if ('error' in ep) return `${ep.error} Click to set it up.`;
    if (!token) return 'Not signed in to SecFlash yet. Click to sign in.';
    return '';
  };

  const clientNow = (): McpClient => {
    const ep = endpointOf(config().get<string>('serverUrl', ''));
    if ('error' in ep) throw new Error(ep.error);
    if (!client || client.endpoint !== ep.endpoint) client = new McpClient(ep.endpoint, token, fetchFn, version);
    return client;
  };

  const refresh = (): void => {
    const scope = vscode.window.activeTextEditor?.document.uri;
    status.show({
      enabled: config(scope).get<boolean>('enabled', true),
      setup: setupProblem(),
      runner: runner.state,
      count: findings.count(),
      note,
    });
  };

  const runner = new CheckRunner({
    async check(job) {
      const args: Record<string, unknown> = { path: job.path, content: job.content };
      if (job.appId !== null && job.appId !== undefined) args.app_id = job.appId;
      return parseAnswer(await clientNow().callOk('check_file', args));
    },
    result(key, answer) {
      const doc = openDoc(key);
      if (!doc) return; // closed meanwhile: its problems are cleared already
      findings.set(doc, answer.inScope ? answer.findings : []);
      note = answer.complete
        ? ''
        : `${vscode.workspace.asRelativePath(doc.uri, false)} was checked without the Opengrep rules this time (${answer.opengrep}); save it again later for the full check.`;
      refresh();
    },
    failed(key, message) {
      const doc = openDoc(key);
      if (doc) findings.clear(doc.uri);
      note = message;
      refresh();
    },
    state: () => refresh(),
  });

  const reload = async (): Promise<void> => {
    token = (await context.secrets.get(TOKEN_KEY)) ?? '';
    client = null;
    runner.reset();
    refresh();
  };

  const onSave = (doc: vscode.TextDocument): void => {
    if (!config(doc.uri).get<boolean>('enabled', true) || setupProblem()) return;
    const job = jobFor(doc);
    if (typeof job !== 'string') runner.saved(job);
  };

  /** The MCP endpoint, asking for the address first when it isn't set; null when cancelled. */
  const askAddress = async (): Promise<string | null> => {
    const now = endpointOf(config().get<string>('serverUrl', ''));
    if (!('error' in now)) return now.endpoint;
    const url = await vscode.window.showInputBox({
      title: 'SecFlash address',
      prompt: 'Your SecFlash address, such as https://secflash.example.com',
      ignoreFocusOut: true,
      validateInput: (v) => {
        const ep = endpointOf(v);
        return 'error' in ep ? ep.error : undefined;
      },
    });
    if (url === undefined) return null;
    await config().update('serverUrl', url.trim(), vscode.ConfigurationTarget.Global);
    const ep = endpointOf(url);
    return 'error' in ep ? null : ep.endpoint;
  };

  const setToken = async (given?: unknown): Promise<void> => {
    let value = typeof given === 'string' ? given.trim() : '';
    if (!value) {
      if ((await askAddress()) === null) return;
      const entered = await vscode.window.showInputBox({
        title: 'SecFlash token',
        prompt: 'An MCP token from SecFlash, MCP, Tokens, that may use check_file. It is kept in VS Code\'s secret storage.',
        password: true,
        ignoreFocusOut: true,
        validateInput: (v) => (v.trim() ? undefined : 'Paste the token.'),
      });
      if (entered === undefined) return;
      value = entered.trim();
    }
    await context.secrets.store(TOKEN_KEY, value);
    await reload();
    if (typeof given !== 'string') void vscode.window.showInformationMessage('SecFlash token saved. Files are checked when you save them.');
  };

  let signingIn = false;
  const signIn = async (): Promise<void> => {
    if (signingIn) return;
    const endpoint = await askAddress();
    if (endpoint === null) return;
    const base = baseOf(endpoint);
    signingIn = true;
    try {
      const started = await startSignIn(fetchFn, base, hostname());
      const got = await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: `SecFlash: allow the code ${started.userCode} in your browser`,
          cancellable: true,
        },
        async (_progress, cancel) => {
          const opened = await vscode.env.openExternal(vscode.Uri.parse(started.link));
          if (!opened) {
            void vscode.window.showInformationMessage(`Open ${started.link} and allow the code ${started.userCode}.`);
          }
          return waitForToken(fetchFn, base, started, realWaiting(() => cancel.isCancellationRequested));
        },
      );
      if (got === null) return;
      await context.secrets.store(TOKEN_KEY, got);
      await reload();
      void vscode.window.showInformationMessage('Signed in to SecFlash. Files are checked when you save them.');
    } catch (err) {
      const message =
        err instanceof SignInError ? err.message : `Sign-in failed: ${mask(String((err as Error)?.message ?? err))}`;
      const pick = await vscode.window.showErrorMessage(message, 'Sign in again');
      if (pick === 'Sign in again') void signIn();
    } finally {
      signingIn = false;
    }
  };

  const removeToken = async (): Promise<void> => {
    await context.secrets.delete(TOKEN_KEY);
    findings.clearAll();
    await reload();
    void vscode.window.showInformationMessage('SecFlash token removed.');
  };

  const checkFile = (): void => {
    const doc = vscode.window.activeTextEditor?.document;
    if (!doc) {
      void vscode.window.showInformationMessage('Open a file to check it.');
      return;
    }
    const missing = setupProblem();
    if (missing) {
      void signIn();
      return;
    }
    const job = jobFor(doc);
    if (typeof job === 'string') {
      void vscode.window.showInformationMessage(job);
      return;
    }
    runner.checkNow(job);
  };

  const fix = async (uri: vscode.Uri, list: Finding[]): Promise<void> => {
    if (!list.length) {
      void vscode.window.showInformationMessage('SecFlash has no problems to fix in this file.');
      return;
    }
    const rel = vscode.workspace.asRelativePath(uri, false).replace(/\\/g, '/');
    await sendToAgent(buildRequest(rel, list), vscode.workspace.getWorkspaceFolder(uri));
  };

  context.subscriptions.push(
    findings,
    status,
    vscode.languages.registerHoverProvider({ scheme: 'file' }, findings),
    vscode.languages.registerCodeActionsProvider({ scheme: 'file' }, findings, {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    }),
    vscode.commands.registerCommand('secflash.signIn', signIn),
    vscode.commands.registerCommand('secflash.setToken', setToken),
    vscode.commands.registerCommand('secflash.removeToken', removeToken),
    vscode.commands.registerCommand('secflash.checkFile', checkFile),
    vscode.commands.registerCommand('secflash.fixAll', (uri?: vscode.Uri) => {
      const target = uri instanceof vscode.Uri ? uri : vscode.window.activeTextEditor?.document.uri;
      if (!target) return;
      return fix(target, findings.of(target));
    }),
    vscode.commands.registerCommand('secflash.fixOne', (uri: vscode.Uri, f: Finding) => {
      if (uri instanceof vscode.Uri && f) return fix(uri, [f]);
      return undefined;
    }),
    vscode.workspace.onDidSaveTextDocument(onSave),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      findings.clear(doc.uri);
      runner.forget(doc.uri.toString());
    }),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (!e.affectsConfiguration('secflash')) return;
      if (e.affectsConfiguration('secflash.serverUrl')) {
        client = null;
        runner.reset();
      }
      if (e.affectsConfiguration('secflash.enabled')) {
        for (const doc of vscode.workspace.textDocuments) {
          if (!config(doc.uri).get<boolean>('enabled', true)) findings.clear(doc.uri);
        }
      }
      refresh();
    }),
    context.secrets.onDidChange((e) => {
      if (e.key === TOKEN_KEY) void reload();
    }),
    vscode.window.onDidChangeActiveTextEditor(() => refresh()),
    findings.onDidChange(() => refresh()),
  );

  void reload().then(async () => {
    if (token || context.globalState.get<boolean>(ASKED_KEY)) return;
    await context.globalState.update(ASKED_KEY, true);
    // Signing in is the one way offered here; a token (for a machine without a browser) is set with
    // the "SecFlash: Set token" command.
    const pick = await vscode.window.showInformationMessage(
      'Sign in to your SecFlash to check files when you save them.',
      'Sign in',
    );
    if (pick === 'Sign in') void signIn();
  });
}

export function deactivate(): void {
  // Everything is disposed through context.subscriptions.
}
