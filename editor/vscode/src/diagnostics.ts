// Shows check_file's findings in the editor: underlines in a DiagnosticCollection (source
// "SecFlash", the SF code as code, the fix as related information), a hover with what, fix and
// severity, and the "Fix with my agent" quick fixes on each SecFlash problem.
// Uses: vscode, ./core/findings. Used by: src/extension.ts.

import * as vscode from 'vscode';
import { type Finding, levelOf } from './core/findings';

export const SOURCE = 'SecFlash';
const LEVEL = {
  error: vscode.DiagnosticSeverity.Error,
  warning: vscode.DiagnosticSeverity.Warning,
  information: vscode.DiagnosticSeverity.Information,
};

/** Text as Markdown that shows as written. MarkdownString.appendText also turns every space into
 *  &nbsp;, so a long fix would never wrap in the hover; this escapes only the Markdown and HTML
 *  characters. */
export function plain(text: string): string {
  return text.replace(/[\\`*_{}[\]()#+\-.!|<>~&]/g, '\\$&').replace(/\r?\n/g, '  \n');
}

function lineRange(doc: vscode.TextDocument, line: number | null): vscode.Range {
  if (doc.lineCount === 0) return new vscode.Range(0, 0, 0, 0);
  const n = Math.min(Math.max((line ?? 1) - 1, 0), doc.lineCount - 1);
  const l = doc.lineAt(n);
  const start = l.isEmptyOrWhitespace ? 0 : l.firstNonWhitespaceCharacterIndex;
  return new vscode.Range(n, start, n, l.range.end.character);
}

export class Findings implements vscode.HoverProvider, vscode.CodeActionProvider {
  readonly collection = vscode.languages.createDiagnosticCollection('secflash');
  private readonly byUri = new Map<string, Finding[]>();
  private readonly changed = new vscode.EventEmitter<void>();
  readonly onDidChange = this.changed.event;

  /** Replace a file's findings. An empty list clears its underlines. */
  set(doc: vscode.TextDocument, findings: Finding[]): void {
    const key = doc.uri.toString();
    if (!findings.length) {
      this.clear(doc.uri);
      return;
    }
    this.byUri.set(key, findings);
    const diags = findings.map((f) => {
      const range = lineRange(doc, f.line);
      const d = new vscode.Diagnostic(range, f.what, LEVEL[levelOf(f.severity) ?? 'information']);
      d.source = SOURCE;
      if (f.code) d.code = f.code;
      if (f.fix) d.relatedInformation = [new vscode.DiagnosticRelatedInformation(new vscode.Location(doc.uri, range), `Fix: ${f.fix}`)];
      return d;
    });
    this.collection.set(doc.uri, diags);
    this.changed.fire();
  }

  clear(uri: vscode.Uri): void {
    this.byUri.delete(uri.toString());
    this.collection.delete(uri);
    this.changed.fire();
  }

  clearAll(): void {
    this.byUri.clear();
    this.collection.clear();
    this.changed.fire();
  }

  of(uri: vscode.Uri): Finding[] {
    return this.byUri.get(uri.toString()) ?? [];
  }

  count(): number {
    let n = 0;
    for (const list of this.byUri.values()) n += list.length;
    return n;
  }

  /** The findings shown on one line of a file (by their underline's line). */
  private onLine(doc: vscode.TextDocument, line: number): Finding[] {
    return this.of(doc.uri).filter((f) => lineRange(doc, f.line).start.line === line);
  }

  provideHover(doc: vscode.TextDocument, pos: vscode.Position): vscode.Hover | undefined {
    const here = this.onLine(doc, pos.line);
    if (!here.length) return undefined;
    const md = new vscode.MarkdownString();
    here.forEach((f, i) => {
      if (i) md.appendMarkdown('\n\n---\n\n');
      md.appendMarkdown(`**${plain(`${SOURCE} ${f.code}`.trim())}**  \n`);
      md.appendMarkdown(plain(`Severity: ${f.severity}` + (f.confidence ? `, confidence: ${f.confidence}` : '')));
      md.appendMarkdown('\n\n' + plain(f.what));
      if (f.fix) md.appendMarkdown('\n\n**Fix:** ' + plain(f.fix));
    });
    return new vscode.Hover(md);
  }

  provideCodeActions(
    doc: vscode.TextDocument,
    _range: vscode.Range,
    context: vscode.CodeActionContext,
  ): vscode.CodeAction[] {
    const ours = context.diagnostics.filter((d) => d.source === SOURCE);
    if (!ours.length) return [];
    const all = this.of(doc.uri);
    const actions: vscode.CodeAction[] = [];
    for (const d of ours) {
      const code = typeof d.code === 'object' ? String(d.code.value) : String(d.code ?? '');
      const f = all.find((x) => x.what === d.message && x.code === code && lineRange(doc, x.line).start.line === d.range.start.line);
      if (!f) continue;
      const a = new vscode.CodeAction('Fix with my agent', vscode.CodeActionKind.QuickFix);
      a.diagnostics = [d];
      a.command = { title: 'Fix with my agent', command: 'secflash.fixOne', arguments: [doc.uri, f] };
      actions.push(a);
    }
    if (all.length > 1) {
      const a = new vscode.CodeAction('Fix all in this file with my agent', vscode.CodeActionKind.QuickFix);
      a.command = { title: 'Fix all in this file', command: 'secflash.fixAll', arguments: [doc.uri] };
      actions.push(a);
    }
    return actions;
  }

  dispose(): void {
    this.collection.dispose();
    this.changed.dispose();
  }
}
