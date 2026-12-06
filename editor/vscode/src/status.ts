// The status bar item: "SecFlash" with the number of problems, "SecFlash: waiting" while files wait
// for a free place, "SecFlash: not reachable" (checks pause, work goes on) and "SecFlash: set up"
// when the address or token is missing or refused. Clicking opens the Problems panel, or Sign in.
// Uses: vscode, ./core/runner (RunnerState). Used by: src/extension.ts.

import * as vscode from 'vscode';
import type { RunnerState } from './core/runner';

export interface StatusInput {
  enabled: boolean;
  setup: string; // what is missing ('' when the address and token are set)
  runner: RunnerState;
  count: number;
  note: string; // the last thing worth saying about a file, such as an incomplete check
}

export class Status {
  private readonly item = vscode.window.createStatusBarItem('secflash.status', vscode.StatusBarAlignment.Left, 50);

  constructor() {
    this.item.name = 'SecFlash';
  }

  show(s: StatusInput): void {
    const i = this.item;
    if (!s.enabled) {
      i.hide();
      return;
    }
    i.backgroundColor = undefined;
    if (s.setup || s.runner.problem === 'denied') {
      i.text = 'SecFlash: set up';
      i.tooltip = s.setup || s.runner.detail;
      i.command = 'secflash.signIn';
    } else if (s.runner.problem === 'unreachable') {
      i.text = 'SecFlash: not reachable';
      i.tooltip = `${s.runner.detail}\nYou can keep working; files are checked again when SecFlash answers.`;
      i.command = 'workbench.actions.view.problems';
    } else if (s.runner.waiting > 0) {
      i.text = 'SecFlash: waiting';
      i.tooltip = `${s.runner.waiting} file(s) wait: SecFlash checks at most 28 files a minute from this editor.`;
      i.command = 'workbench.actions.view.problems';
    } else {
      i.text = `SecFlash ${s.count}`;
      const busy = s.runner.running ? 'Checking. ' : '';
      i.tooltip = `${busy}${s.count} problem(s) found in open files.${s.note ? `\n${s.note}` : ''}`;
      i.command = 'workbench.actions.view.problems';
    }
    i.show();
  }

  dispose(): void {
    this.item.dispose();
  }
}
