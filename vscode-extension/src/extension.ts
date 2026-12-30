import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import {
  LanguageClient,
  LanguageClientOptions,
  ServerOptions,
} from 'vscode-languageclient/node';
import { CodeDEESidebarProvider } from './sidebarProvider';
import { CodeDEEDashboardPanel } from './dashboardPanel';

const PATCH_SCHEME = 'codedee-patch';

class PatchContentProvider implements vscode.TextDocumentContentProvider {
  private readonly contents = new Map<string, string>();
  private readonly emitter = new vscode.EventEmitter<vscode.Uri>();
  public readonly onDidChange = this.emitter.event;

  public set(uri: vscode.Uri, text: string): void {
    this.contents.set(uri.toString(), text);
    this.emitter.fire(uri);
  }

  public provideTextDocumentContent(uri: vscode.Uri): string {
    return this.contents.get(uri.toString()) ?? '';
  }
}

interface ActivePatchDiff {
  targetId: string;
  uri: string;
  filePath: string;
  startLine: number;
  endLine: number;
  patchedCode: string;
  patchedFull?: string;
  label: string;
  optionNumber: number;
  virtualUri: vscode.Uri;
}

class PatchCodeLensProvider implements vscode.CodeLensProvider {
  private readonly emitter = new vscode.EventEmitter<void>();
  public readonly onDidChangeCodeLenses = this.emitter.event;
  private activeDiff: ActivePatchDiff | undefined;

  public setActiveDiff(diff: ActivePatchDiff | undefined): void {
    this.activeDiff = diff;
    this.emitter.fire();
  }

  public provideCodeLenses(document: vscode.TextDocument): vscode.CodeLens[] {
    if (!this.activeDiff || document.uri.toString() !== this.activeDiff.virtualUri.toString()) {
      return [];
    }
    const lineIdx = Math.max(0, Math.min(this.activeDiff.startLine - 1, document.lineCount - 1));
    const range = new vscode.Range(lineIdx, 0, lineIdx, 0);
    return [
      new vscode.CodeLens(range, {
        title: `$(check) Apply Option ${this.activeDiff.optionNumber} (${this.activeDiff.label})`,
        command: 'codedee.applyActiveDiffPatch',
      }),
      new vscode.CodeLens(range, {
        title: '$(close) Discard',
        command: 'codedee.discardActiveDiffPatch',
      }),
    ];
  }
}

let client: LanguageClient | undefined;
let statusBar: vscode.StatusBarItem | undefined;
let sidebarProvider: CodeDEESidebarProvider | undefined;
let activeDiff: ActivePatchDiff | undefined;

function resolvePythonExecutable(workspaceRoot: string | undefined, repoRoot: string): string {
  const configured = vscode.workspace.getConfiguration('codedee').get<string>('pythonPath')?.trim();
  if (configured && fs.existsSync(configured)) {
    return configured;
  }
  for (const base of [workspaceRoot, repoRoot]) {
    if (!base) {
      continue;
    }
    const candidates = [
      path.join(base, '.venv', 'Scripts', 'python.exe'),
      path.join(base, '.venv', 'bin', 'python'),
      path.join(base, 'venv', 'Scripts', 'python.exe'),
      path.join(base, 'venv', 'bin', 'python'),
    ];
    for (const c of candidates) {
      if (fs.existsSync(c)) {
        return c;
      }
    }
  }
  return process.platform === 'win32' ? 'python' : 'python3';
}

function currentSettingsPayload(): Record<string, unknown> {
  const cfg = vscode.workspace.getConfiguration('codedee');
  return {
    codedee: {
      llm: {
        provider: cfg.get('llm.provider', 'ollama'),
        url: cfg.get('llm.url', ''),
        model: cfg.get('llm.model', 'qwen2.5-coder:7b'),
        promptMode: cfg.get('llm.promptMode', 'zero-shot'),
      },
      security: {
        maxHops: cfg.get('security.maxHops', 4),
      },
    },
  };
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
  const repoRoot = path.resolve(context.extensionPath, '..');
  const pythonCmd = resolvePythonExecutable(workspaceRoot, repoRoot);

  const serverOptions: ServerOptions = {
    command: pythonCmd,
    args: ['-m', 'codedee.lsp.server'],
    options: {
      cwd: workspaceRoot || repoRoot,
      env: {
        ...process.env,
        PYTHONPATH: [repoRoot, process.env.PYTHONPATH].filter(Boolean).join(path.delimiter),
      },
    },
  };

  const clientOptions: LanguageClientOptions = {
    documentSelector: [
      { scheme: 'file', language: 'python' },
      { scheme: 'file', language: 'javascript' },
      { scheme: 'file', language: 'javascriptreact' },
      { scheme: 'file', language: 'typescript' },
      { scheme: 'file', language: 'typescriptreact' },
    ],
  };

  client = new LanguageClient('codedee', 'CodeDEE Language Server', serverOptions, clientOptions);
  await client.start();

  // Stream real-time LLM thinking / 3-Gate synthesis stages straight into the Dashboard UI
  client.onNotification('codedee/progress', (payload: any) => {
    CodeDEEDashboardPanel.active?.setProgress(
      payload.targetId,
      payload.stage,
      payload.cancelId
    );
  });

  await client.sendNotification('workspace/didChangeConfiguration', {
    settings: currentSettingsPayload(),
  });

  const patchProvider = new PatchContentProvider();
  const patchCodeLensProvider = new PatchCodeLensProvider();
  context.subscriptions.push(
    vscode.workspace.registerTextDocumentContentProvider(PATCH_SCHEME, patchProvider),
    vscode.languages.registerCodeLensProvider({ scheme: PATCH_SCHEME }, patchCodeLensProvider)
  );

  // Status Bar Badge (click opens whole-project Dashboard)
  statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.command = 'codedee.openDashboard';
  statusBar.text = '$(shield) CodeDEE';
  statusBar.show();
  context.subscriptions.push(statusBar);

  const checkHealth = async () => {
    if (!client) {
      return;
    }
    const health: any = await client.sendRequest('codedee/checkLlmHealth', {});
    if (statusBar) {
      if (health.online) {
        const model = vscode.workspace.getConfiguration('codedee').get<string>('llm.model', 'qwen2.5-coder:7b');
        statusBar.text = `$(shield) CodeDEE: ${health.provider} (${model})`;
        statusBar.tooltip = `Local LLM online at ${health.base_url} — click to open CodeDEE Dashboard`;
      } else {
        statusBar.text = `$(shield) CodeDEE: Offline (Symbolic)`;
        statusBar.tooltip = (health.error || 'Local LLM offline') + ' — click to open CodeDEE Dashboard';
      }
    }
    sidebarProvider?.updateHealth(health);
    CodeDEEDashboardPanel.active?.updateHealth(health);
  };

  const refreshWorkspace = async (doc?: vscode.TextDocument) => {
    if (!client) {
      return;
    }
    const activeDoc = doc || vscode.window.activeTextEditor?.document;
    const activeUri = activeDoc && activeDoc.uri.scheme === 'file' ? activeDoc.uri.toString() : undefined;

    try {
      const wsReport = await client.sendRequest('codedee/getWorkspaceReport', { activeUri });
      CodeDEEDashboardPanel.active?.updateWorkspaceReport(wsReport);
    } catch {
      // Ignore transient errors during workspace switch
    }

    if (activeUri) {
      try {
        const fileReport = await client.sendRequest('codedee/getFileReport', { uri: activeUri });
        sidebarProvider?.updateReport(fileReport);
      } catch {
        // Ignore unsupported active file
      }
    }
  };

  const ensureDashboardOpen = (): CodeDEEDashboardPanel => {
    return CodeDEEDashboardPanel.createOrShow(context.extensionUri, dashboardHandlers);
  };

  const reviewFinding = async (uri: string, findingId: string) => {
    if (!client) {
      return;
    }
    const panel = ensureDashboardOpen();
    const cancelId = `rev-${Date.now()}`;
    panel.setProgress(findingId, 'Retrieving Top-5 D2 RAG cards…', cancelId);
    try {
      const res: any = await client.sendRequest('codedee/reviewFinding', {
        uri,
        findingId,
        cancelId,
      });
      panel.setProgress(findingId, null);
      if (res.error) {
        panel.setNotice('error', res.error);
      } else if (res.status === 'cleared_safe') {
        panel.setNotice('success', `Cleared as Safe (${res.verdict?.cwe_id}).`);
      } else {
        panel.setNotice('info', `LLM Confirmed ${res.verdict?.cwe_id} (${res.latency_ms} ms).`);
      }
      await refreshWorkspace();
    } catch (err: any) {
      panel.setProgress(findingId, null);
      panel.setNotice('error', String(err?.message || err));
    }
  };

  const synthesizePatches = async (
    uri: string,
    targetId: string,
    mode: 'security' | 'refactor' = 'security'
  ) => {
    if (!client) {
      return;
    }
    const panel = ensureDashboardOpen();
    const cancelId = `fix-${Date.now()}`;
    panel.setProgress(targetId, 'Generating up to 3 verified patch options (G1/G2/G3)…', cancelId);
    try {
      const res: any = await client.sendRequest('codedee/synthesizePatch', {
        uri,
        targetId,
        mode,
        numVariants: 3,
        cancelId,
      });
      panel.setPatchResult(targetId, uri, res);
      if (res.verified && res.options?.length) {
        const firstOpt = res.options[0];
        await openDiffPreview(
          uri,
          res.file_path,
          res.start_line,
          res.end_line,
          firstOpt.patched_code,
          firstOpt.label,
          targetId,
          1,
          firstOpt.patched_full
        );
        panel.setNotice(
          'success',
          `${res.options.length} verified patch option(s) ready — switch options below to live-update the Editor Diff, then Apply.`
        );
      } else {
        panel.setNotice('error', res.message || 'No candidate patch passed all 3 gates.');
      }
    } catch (err: any) {
      panel.setProgress(targetId, null);
      panel.setNotice('error', String(err?.message || err));
    }
  };

  const closePatchDiffTab = async () => {
    for (const group of vscode.window.tabGroups.all) {
      for (const tab of group.tabs) {
        const input: any = tab.input;
        if (input?.modified?.scheme === PATCH_SCHEME || input?.uri?.scheme === PATCH_SCHEME) {
          await vscode.window.tabGroups.close(tab);
        }
      }
    }
    activeDiff = undefined;
    patchCodeLensProvider.setActiveDiff(undefined);
  };

  const applyPatchOption = async (
    uri: string,
    filePath: string,
    startLine: number,
    endLine: number,
    patchedCode: string,
    patchedFull?: string
  ) => {
    const targetUri = vscode.Uri.parse(uri);
    const doc = await vscode.workspace.openTextDocument(targetUri);
    const edit = new vscode.WorkspaceEdit();
    if (patchedFull) {
      const fullRange = new vscode.Range(
        new vscode.Position(0, 0),
        doc.lineAt(Math.max(0, doc.lineCount - 1)).range.end
      );
      edit.replace(targetUri, fullRange, patchedFull);
    } else {
      const startPos = new vscode.Position(Math.max(0, startLine - 1), 0);
      const endLineIdx = Math.min(Math.max(0, endLine - 1), doc.lineCount - 1);
      const endPos = doc.lineAt(endLineIdx).range.end;
      edit.replace(targetUri, new vscode.Range(startPos, endPos), patchedCode);
    }
    await vscode.workspace.applyEdit(edit);
    await doc.save();
    await closePatchDiffTab();
    CodeDEEDashboardPanel.active?.setNotice('success', `Applied verified patch to ${filePath} and re-scanned workspace.`);
    await refreshWorkspace(doc);
  };

  const buildMergedPatch = async (
    uri: string,
    filePath: string,
    startLine: number,
    endLine: number,
    patchedCode: string,
    patchedFull?: string
  ): Promise<{ targetUri: vscode.Uri; virtualUri: vscode.Uri; merged: string }> => {
    const targetUri = vscode.Uri.parse(uri);
    const doc = await vscode.workspace.openTextDocument(targetUri);
    let merged = patchedFull;
    if (!merged) {
      const lines = doc.getText().split(/\r?\n/);
      const repLines = patchedCode.split(/\r?\n/);
      merged = [
        ...lines.slice(0, startLine - 1),
        ...repLines,
        ...lines.slice(endLine),
      ].join('\n');
    }
    // Stable URI per file so switching Option 1/2/3 updates the open diff tab live in place
    const virtualUri = vscode.Uri.parse(`${PATCH_SCHEME}:/${encodeURIComponent(filePath)}`);
    return { targetUri, virtualUri, merged };
  };

  const openDiffPreview = async (
    uri: string,
    filePath: string,
    startLine: number,
    endLine: number,
    patchedCode: string,
    label: string,
    targetId: string,
    optionNumber: number,
    patchedFull?: string
  ) => {
    const { targetUri, virtualUri, merged } = await buildMergedPatch(
      uri,
      filePath,
      startLine,
      endLine,
      patchedCode,
      patchedFull
    );
    activeDiff = { targetId, uri, filePath, startLine, endLine, patchedCode, patchedFull, label, optionNumber, virtualUri };
    patchProvider.set(virtualUri, merged);
    patchCodeLensProvider.setActiveDiff(activeDiff);
    await vscode.commands.executeCommand(
      'vscode.diff',
      targetUri,
      virtualUri,
      `CodeDEE Verified Patch — ${filePath}`,
      { viewColumn: vscode.ViewColumn.One, preserveFocus: true }
    );
  };

  const syncDiffPreview = async (
    uri: string,
    filePath: string,
    startLine: number,
    endLine: number,
    patchedCode: string,
    label: string,
    targetId: string,
    optionNumber: number,
    patchedFull?: string
  ) => {
    const { virtualUri, merged } = await buildMergedPatch(
      uri,
      filePath,
      startLine,
      endLine,
      patchedCode,
      patchedFull
    );
    const hasOpenDiff = vscode.window.tabGroups.all.some((g) =>
      g.tabs.some((t) => (t.input as any)?.modified?.toString() === virtualUri.toString())
    );
    if (!hasOpenDiff) {
      return;
    }
    activeDiff = { targetId, uri, filePath, startLine, endLine, patchedCode, patchedFull, label, optionNumber, virtualUri };
    patchProvider.set(virtualUri, merged);
    patchCodeLensProvider.setActiveDiff(activeDiff);
  };

  const discardDiffPreview = async (_targetId: string) => {
    await closePatchDiffTab();
  };

  const applyActiveDiffPatch = async () => {
    if (!activeDiff) {
      return;
    }
    const { targetId, uri, filePath, startLine, endLine, patchedCode, patchedFull } = activeDiff;
    await applyPatchOption(uri, filePath, startLine, endLine, patchedCode, patchedFull);
    if (targetId) {
      CodeDEEDashboardPanel.active?.clearPatchResult(targetId);
    }
  };

  const discardActiveDiffPatch = async () => {
    const tid = activeDiff?.targetId;
    await closePatchDiffTab();
    if (tid) {
      CodeDEEDashboardPanel.active?.clearPatchResult(tid);
    }
  };

  const cancelActive = async (cancelId: string) => {
    if (!client) {
      return;
    }
    await client.sendRequest('codedee/cancelRequest', { cancelId });
  };

  const ignoreFinding = async (uri: string, findingId: string) => {
    if (!client) {
      return;
    }
    await client.sendRequest('codedee/ignoreFinding', { uri, findingId });
    await refreshWorkspace();
  };

  const openLine = async (uri: string, line: number) => {
    const doc = await vscode.workspace.openTextDocument(vscode.Uri.parse(uri));
    const editor = await vscode.window.showTextDocument(doc, vscode.ViewColumn.One);
    const pos = new vscode.Position(Math.max(0, line - 1), 0);
    editor.selection = new vscode.Selection(pos, pos);
    editor.revealRange(new vscode.Range(pos, pos), vscode.TextEditorRevealType.InCenter);
  };

  const dashboardHandlers = {
    onRefreshWorkspace: () => refreshWorkspace(),
    onCheckHealth: checkHealth,
    onOpenSettings: () => void vscode.commands.executeCommand('workbench.action.openSettings', 'codedee'),
    onReviewFinding: reviewFinding,
    onSynthesizePatches: synthesizePatches,
    onApplyPatchOption: applyPatchOption,
    onOpenDiffPreview: openDiffPreview,
    onSyncDiffPreview: syncDiffPreview,
    onDiscardDiffPreview: discardDiffPreview,
    onCancelActive: cancelActive,
    onIgnoreFinding: ignoreFinding,
    onOpenLine: openLine,
  };

  const openDashboard = () => {
    ensureDashboardOpen();
    void refreshWorkspace();
    void checkHealth();
  };

  sidebarProvider = new CodeDEESidebarProvider({
    onOpenDashboard: openDashboard,
    onRefresh: () => refreshWorkspace(),
    onCheckHealth: checkHealth,
    onReviewFinding: reviewFinding,
    onSynthesizePatch: synthesizePatches,
    onIgnoreFinding: ignoreFinding,
    onOpenLine: openLine,
  });

  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider(CodeDEESidebarProvider.viewType, sidebarProvider),
    vscode.commands.registerCommand('codedee.openDashboard', openDashboard),
    vscode.commands.registerCommand('codedee.refreshSidebar', () => refreshWorkspace()),
    vscode.commands.registerCommand('codedee.checkHealth', checkHealth),
    vscode.commands.registerCommand('codedee.reviewFinding', reviewFinding),
    vscode.commands.registerCommand('codedee.synthesizePatch', synthesizePatches),
    vscode.commands.registerCommand('codedee.ignoreFinding', ignoreFinding),
    vscode.commands.registerCommand('codedee.applyActiveDiffPatch', applyActiveDiffPatch),
    vscode.commands.registerCommand('codedee.discardActiveDiffPatch', discardActiveDiffPatch),
    vscode.window.onDidChangeActiveTextEditor((ed) => void refreshWorkspace(ed?.document)),
    vscode.workspace.onDidSaveTextDocument((doc) => void refreshWorkspace(doc)),
    vscode.workspace.onDidChangeConfiguration(async (e) => {
      if (e.affectsConfiguration('codedee') && client) {
        await client.sendNotification('workspace/didChangeConfiguration', {
          settings: currentSettingsPayload(),
        });
        await checkHealth();
        await refreshWorkspace();
      }
    })
  );

  void checkHealth();
  void refreshWorkspace();
}

export async function deactivate(): Promise<void> {
  if (client) {
    await client.stop();
  }
}
