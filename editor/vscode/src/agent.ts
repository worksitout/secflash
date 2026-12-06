// Sends a "Fix with my agent" request the way secflash.agent says: copy it to the clipboard, put it
// into VS Code's chat box (workbench.action.chat.open with a query, left for the person to send),
// or run secflash.agentCommand as a task with a program and an argument list (no shell). Where
// chat or the command can't be used, the request is copied instead.
// Uses: vscode, ./core/request. Used by: src/extension.ts.

import * as vscode from 'vscode';
import { argvFor, unsafeProgram } from './core/request';

async function copy(request: string, why = ''): Promise<void> {
  await vscode.env.clipboard.writeText(request);
  void vscode.window.showInformationMessage(
    `${why ? `${why} ` : ''}SecFlash copied the request. Paste it into your agent.`,
  );
}

async function chat(request: string): Promise<void> {
  const all = await vscode.commands.getCommands(true);
  if (!all.includes('workbench.action.chat.open')) {
    await copy(request, "This editor's chat can't be opened from an add-on.");
    return;
  }
  try {
    // isPartialQuery: the text goes into the chat box and waits for the person to send it.
    await vscode.commands.executeCommand('workbench.action.chat.open', { query: request, isPartialQuery: true });
  } catch {
    await copy(request, "The chat didn't open.");
  }
}

async function terminal(request: string, folder: vscode.WorkspaceFolder | undefined): Promise<void> {
  if (!vscode.workspace.isTrusted) {
    await copy(request, 'This workspace is not trusted, so no command is run.');
    return;
  }
  const template = vscode.workspace.getConfiguration('secflash').get<string>('agentCommand', 'claude {prompt}');
  let argv: { program: string; args: string[] };
  try {
    argv = argvFor(template, request);
  } catch (exc) {
    await copy(request, exc instanceof Error ? exc.message : String(exc));
    return;
  }
  const unsafe = unsafeProgram(argv.program);
  if (unsafe) {
    await copy(request, unsafe);
    return;
  }
  const exec = new vscode.ProcessExecution(argv.program, argv.args, folder ? { cwd: folder.uri.fsPath } : undefined);
  const task = new vscode.Task(
    { type: 'secflash' },
    folder ?? vscode.TaskScope.Workspace,
    'Fix with my agent',
    'SecFlash',
    exec,
  );
  task.presentationOptions = { reveal: vscode.TaskRevealKind.Always, focus: true, panel: vscode.TaskPanelKind.New };
  try {
    await vscode.tasks.executeTask(task);
  } catch {
    await copy(request, `${argv.program} didn't start.`);
  }
}

/** Send one request to the agent picked in secflash.agent. */
export async function sendToAgent(request: string, folder: vscode.WorkspaceFolder | undefined): Promise<void> {
  const how = vscode.workspace.getConfiguration('secflash').get<string>('agent', 'copy');
  if (how === 'vscode-chat') return chat(request);
  if (how === 'terminal') return terminal(request, folder);
  return copy(request);
}
