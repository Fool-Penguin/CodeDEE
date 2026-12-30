import * as vscode from 'vscode';

export interface DashboardHandlers {
  onRefreshWorkspace: () => Promise<void>;
  onCheckHealth: () => Promise<void>;
  onOpenSettings: () => void;
  onReviewFinding: (uri: string, findingId: string) => Promise<void>;
  onSynthesizePatches: (uri: string, targetId: string, mode: 'security' | 'refactor') => Promise<void>;
  onApplyPatchOption: (
    uri: string,
    filePath: string,
    startLine: number,
    endLine: number,
    patchedCode: string,
    patchedFull?: string
  ) => Promise<void>;
  onOpenDiffPreview: (
    uri: string,
    filePath: string,
    startLine: number,
    endLine: number,
    patchedCode: string,
    label: string,
    targetId: string,
    optionNumber: number,
    patchedFull?: string
  ) => Promise<void>;
  onSyncDiffPreview: (
    uri: string,
    filePath: string,
    startLine: number,
    endLine: number,
    patchedCode: string,
    label: string,
    targetId: string,
    optionNumber: number,
    patchedFull?: string
  ) => Promise<void>;
  onDiscardDiffPreview: (targetId: string) => Promise<void>;
  onCancelActive: (cancelId: string) => Promise<void>;
  onIgnoreFinding: (uri: string, findingId: string) => Promise<void>;
  onOpenLine: (uri: string, line: number) => Promise<void>;
}

/**
 * Whole-Project CodeDEE Workbench (WebviewPanel).
 *
 * Precision IDE design (anti-slop):
 *   - Master-Detail split layout (Project Navigator + Detail Inspector)
 *   - Zero gradients, zero glowing orbs, zero nested-card clutter
 *   - Reactive DOM updates via postMessage (no full-page HTML flicker)
 *   - Live in-UI LLM thinking / 3-Gate synthesis progress with inline Cancel
 *   - In-UI 3-option Verified Patch Picker with inline unified diff & 1-click Apply
 */
export class CodeDEEDashboardPanel {
  public static readonly viewType = 'codedee.dashboard';
  private static currentPanel: CodeDEEDashboardPanel | undefined;

  private readonly panel: vscode.WebviewPanel;
  private isReady = false;
  private pendingMessages: any[] = [];

  private constructor(
    panel: vscode.WebviewPanel,
    private readonly handlers: DashboardHandlers
  ) {
    this.panel = panel;
    this.panel.webview.html = this.buildShellHtml();

    this.panel.onDidDispose(() => {
      CodeDEEDashboardPanel.currentPanel = undefined;
    });

    this.panel.webview.onDidReceiveMessage(async (msg) => {
      switch (msg.type) {
        case 'ready':
          this.isReady = true;
          for (const queued of this.pendingMessages) {
            void this.panel.webview.postMessage(queued);
          }
          this.pendingMessages = [];
          await this.handlers.onRefreshWorkspace();
          await this.handlers.onCheckHealth();
          break;
        case 'refresh':
          await this.handlers.onRefreshWorkspace();
          break;
        case 'checkHealth':
          await this.handlers.onCheckHealth();
          break;
        case 'openSettings':
          this.handlers.onOpenSettings();
          break;
        case 'review':
          await this.handlers.onReviewFinding(msg.uri, msg.findingId);
          break;
        case 'synthesize':
          await this.handlers.onSynthesizePatches(msg.uri, msg.targetId, msg.mode || 'security');
          break;
        case 'applyPatch':
          await this.handlers.onApplyPatchOption(
            msg.uri,
            msg.filePath,
            msg.startLine,
            msg.endLine,
            msg.patchedCode,
            msg.patchedFull
          );
          break;
        case 'openDiff':
          await this.handlers.onOpenDiffPreview(
            msg.uri,
            msg.filePath,
            msg.startLine,
            msg.endLine,
            msg.patchedCode,
            msg.label,
            msg.targetId || '',
            msg.optionNumber || 1,
            msg.patchedFull
          );
          break;
        case 'syncDiff':
          await this.handlers.onSyncDiffPreview(
            msg.uri,
            msg.filePath,
            msg.startLine,
            msg.endLine,
            msg.patchedCode,
            msg.label,
            msg.targetId || '',
            msg.optionNumber || 1,
            msg.patchedFull
          );
          break;
        case 'discardDiff':
          await this.handlers.onDiscardDiffPreview(msg.targetId || '');
          break;
        case 'cancel':
          await this.handlers.onCancelActive(msg.cancelId || '');
          break;
        case 'ignore':
          await this.handlers.onIgnoreFinding(msg.uri, msg.findingId);
          break;
        case 'openLine':
          await this.handlers.onOpenLine(msg.uri, msg.line);
          break;
      }
    });
  }

  public static createOrShow(
    extensionUri: vscode.Uri,
    handlers: DashboardHandlers
  ): CodeDEEDashboardPanel {
    if (CodeDEEDashboardPanel.currentPanel) {
      // Keep CodeDEE locked in its own dedicated column — never yank it into ViewColumn.One
      const currentCol = CodeDEEDashboardPanel.currentPanel.panel.viewColumn ?? vscode.ViewColumn.Two;
      CodeDEEDashboardPanel.currentPanel.panel.reveal(currentCol, true);
      return CodeDEEDashboardPanel.currentPanel;
    }

    const panel = vscode.window.createWebviewPanel(
      CodeDEEDashboardPanel.viewType,
      'CodeDEE',
      { viewColumn: vscode.ViewColumn.Two, preserveFocus: false },
      {
        enableScripts: true,
        retainContextWhenHidden: true,
        localResourceRoots: [extensionUri],
      }
    );

    panel.iconPath = vscode.Uri.joinPath(extensionUri, 'media', 'icon.svg');
    const instance = new CodeDEEDashboardPanel(panel, handlers);
    CodeDEEDashboardPanel.currentPanel = instance;
    return instance;
  }

  public static get active(): CodeDEEDashboardPanel | undefined {
    return CodeDEEDashboardPanel.currentPanel;
  }

  public post(message: Record<string, unknown>): void {
    if (!this.isReady) {
      this.pendingMessages.push(message);
      return;
    }
    void this.panel.webview.postMessage(message);
  }

  public updateWorkspaceReport(report: any): void {
    this.post({ type: 'workspaceReport', report });
  }

  public updateHealth(health: any): void {
    this.post({ type: 'health', health });
  }

  public setProgress(targetId: string, stage: string | null, cancelId?: string): void {
    this.post({ type: 'progress', targetId, stage, cancelId: cancelId || '' });
  }

  public setPatchResult(targetId: string, uri: string, result: any): void {
    this.post({ type: 'patchResult', targetId, uri, result });
  }

  public clearPatchResult(targetId: string): void {
    this.post({ type: 'clearPatchResult', targetId });
  }

  public setNotice(kind: 'info' | 'error' | 'success', text: string): void {
    this.post({ type: 'notice', kind, text });
  }

  private buildShellHtml(): string {
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<style>
  :root {
    --bg: var(--vscode-editor-background);
    --bg-subtle: var(--vscode-sideBar-background);
    --bg-hover: var(--vscode-list-hoverBackground);
    --bg-selected: var(--vscode-list-activeSelectionBackground);
    --fg-selected: var(--vscode-list-activeSelectionForeground);
    --border: var(--vscode-panel-border);
    --fg: var(--vscode-foreground);
    --muted: var(--vscode-descriptionForeground);
    --link: var(--vscode-textLink-foreground);
    --mono: var(--vscode-editor-font-family, ui-monospace, SFMono-Regular, Menlo, monospace);
    --sans: var(--vscode-font-family, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
    --sev-critical: #e5484d;
    --sev-high: #f76b15;
    --sev-medium: #d9a016;
    --ok: #30a46c;
    --diff-add-bg: rgba(48, 164, 108, 0.14);
    --diff-add-fg: #4cc38a;
    --diff-del-bg: rgba(229, 72, 77, 0.14);
    --diff-del-fg: #ff7b72;
  }

  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; padding: 0; overflow: hidden; }
  body {
    font-family: var(--sans);
    font-size: 13px;
    color: var(--fg);
    background: var(--bg);
    display: flex;
    flex-direction: column;
  }

  /* 1. Top Command Bar */
  .topbar {
    height: 44px;
    flex: 0 0 44px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 16px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-subtle);
    gap: 12px;
  }
  .topbar-left { display: flex; align-items: center; gap: 12px; min-width: 0; }
  .wordmark {
    font-weight: 700;
    font-size: 13px;
    letter-spacing: 0.02em;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .sep { color: var(--border); }
  .ws-name {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .seg {
    display: inline-flex;
    border: 1px solid var(--border);
    border-radius: 5px;
    overflow: hidden;
  }
  .seg button {
    background: transparent;
    border: none;
    color: var(--muted);
    font-size: 11px;
    font-weight: 500;
    padding: 4px 10px;
    cursor: pointer;
  }
  .seg button + button { border-left: 1px solid var(--border); }
  .seg button.active {
    background: var(--bg);
    color: var(--fg);
    font-weight: 600;
  }

  .topbar-right { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
  .llm-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    font-family: var(--mono);
    color: var(--muted);
    padding: 4px 8px;
    border-radius: 4px;
    cursor: pointer;
    border: 1px solid transparent;
  }
  .llm-status:hover { border-color: var(--border); color: var(--fg); }
  .led { width: 6px; height: 6px; border-radius: 50%; background: var(--sev-medium); }
  .led.on { background: var(--ok); }

  /* 2. Telemetry Strip (Hairline-only, tabular numerals) */
  .telemetry {
    flex: 0 0 auto;
    display: flex;
    align-items: center;
    gap: 20px;
    padding: 8px 16px;
    border-bottom: 1px solid var(--border);
    font-size: 12px;
    font-variant-numeric: tabular-nums;
    overflow-x: auto;
  }
  .metric-inline { display: inline-flex; align-items: baseline; gap: 6px; white-space: nowrap; }
  .metric-inline .k { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
  .metric-inline .v { font-weight: 700; font-family: var(--mono); font-size: 13px; }
  .metric-inline .v.danger { color: var(--sev-critical); }
  .metric-inline .v.ok { color: var(--ok); }

  /* Inline Toast Banner (replaces VS Code popups) */
  .inline-notice {
    display: none;
    padding: 7px 16px;
    font-size: 12px;
    border-bottom: 1px solid var(--border);
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .inline-notice.show { display: flex; }
  .inline-notice.info { background: rgba(59, 130, 246, 0.1); }
  .inline-notice.success { background: rgba(48, 164, 108, 0.12); color: var(--diff-add-fg); }
  .inline-notice.error { background: rgba(229, 72, 77, 0.12); color: var(--diff-del-fg); }

  /* 3. Split Workbench */
  .workbench {
    flex: 1 1 auto;
    display: flex;
    min-height: 0;
  }

  /* Left Pane: Project Navigator */
  .nav-pane {
    width: 340px;
    flex: 0 0 340px;
    border-right: 1px solid var(--border);
    background: var(--bg-subtle);
    display: flex;
    flex-direction: column;
    min-height: 0;
  }
  .nav-tabs {
    display: flex;
    border-bottom: 1px solid var(--border);
    padding: 0 12px;
    gap: 16px;
  }
  .nav-tab {
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    font-size: 12px;
    font-weight: 600;
    padding: 10px 2px 8px;
    cursor: pointer;
  }
  .nav-tab.active {
    color: var(--fg);
    border-bottom-color: var(--link);
  }
  .nav-search {
    padding: 8px 12px;
    border-bottom: 1px solid var(--border);
  }
  .nav-search input {
    width: 100%;
    background: var(--vscode-input-background);
    color: var(--vscode-input-foreground);
    border: 1px solid var(--vscode-input-border, var(--border));
    border-radius: 4px;
    padding: 5px 8px;
    font-size: 12px;
    outline: none;
  }
  .nav-search input:focus { border-color: var(--vscode-focusBorder); }
  .nav-list {
    flex: 1 1 auto;
    overflow-y: auto;
  }

  .list-row {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 10px 12px 10px 14px;
    border-bottom: 1px solid var(--border);
    border-left: 3px solid transparent;
    cursor: pointer;
  }
  .list-row:hover { background: var(--bg-hover); }
  .list-row.selected { background: var(--bg-selected); color: var(--fg-selected); }
  .list-row.sev-critical { border-left-color: var(--sev-critical); }
  .list-row.sev-high { border-left-color: var(--sev-high); }
  .list-row.sev-medium { border-left-color: var(--sev-medium); }
  .row-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .row-cwe { font-family: var(--mono); font-size: 11px; font-weight: 700; }
  .row-status { font-size: 10px; font-family: var(--mono); opacity: 0.8; text-transform: uppercase; }
  .row-title { font-size: 12.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .row-meta { font-family: var(--mono); font-size: 11px; opacity: 0.72; display: flex; justify-content: space-between; }

  /* Right Pane: Detail Inspector */
  .detail-pane {
    flex: 1 1 auto;
    overflow-y: auto;
    padding: 20px 26px 40px;
    min-width: 0;
  }
  .detail-inner { max-width: 860px; }

  .detail-header {
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }
  .detail-kicker {
    display: flex;
    align-items: center;
    gap: 8px;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    margin-bottom: 6px;
    flex-wrap: wrap;
  }
  .sev-tag { font-weight: 700; text-transform: uppercase; }
  .sev-tag.critical { color: var(--sev-critical); }
  .sev-tag.high { color: var(--sev-high); }
  .sev-tag.medium { color: var(--sev-medium); }
  .detail-title {
    font-size: 20px;
    font-weight: 700;
    letter-spacing: -0.02em;
    margin: 0 0 8px;
  }
  .detail-desc { margin: 0 0 14px; color: var(--fg); opacity: 0.9; line-height: 1.55; }

  .toolbar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

  /* Buttons (Crisp, Flat, Native) */
  .btn {
    border: 1px solid var(--border);
    background: transparent;
    color: var(--fg);
    border-radius: 4px;
    padding: 5px 11px;
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .btn:hover:not(:disabled) { background: var(--bg-hover); }
  .btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .btn-primary {
    background: var(--vscode-button-background);
    color: var(--vscode-button-foreground);
    border-color: transparent;
    font-weight: 600;
  }
  .btn-primary:hover:not(:disabled) { background: var(--vscode-button-hoverBackground); }
  .btn-danger { color: var(--sev-critical); border-color: rgba(229, 72, 77, 0.45); }
  .btn-sm { padding: 3px 8px; font-size: 11px; }
  .link-mono {
    background: none;
    border: none;
    padding: 0;
    color: var(--link);
    font-family: var(--mono);
    font-size: 12px;
    cursor: pointer;
  }
  .link-mono:hover { text-decoration: underline; }

  /* In-UI Live Thinking / Synthesis Bar */
  .thinking-bar {
    margin-top: 16px;
    padding: 12px 14px;
    border: 1px solid var(--border);
    border-left: 3px solid var(--link);
    background: var(--bg-subtle);
    border-radius: 4px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .thinking-left { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .pulse-ring {
    width: 12px; height: 12px; border-radius: 50%;
    border: 2px solid var(--link);
    border-top-color: transparent;
    animation: spin 0.75s linear infinite;
    flex-shrink: 0;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
  .thinking-text { font-size: 12.5px; font-weight: 500; }
  .thinking-timer { font-family: var(--mono); font-size: 11px; color: var(--muted); }

  /* Sections */
  .section {
    padding: 18px 0;
    border-bottom: 1px solid var(--border);
  }
  .section:last-child { border-bottom: none; }
  .section-label {
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
    margin-bottom: 12px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }

  /* 3-Option Verified Patch Picker (In-UI) */
  .patch-tabs {
    display: flex;
    gap: 6px;
    margin-bottom: 12px;
    flex-wrap: wrap;
  }
  .patch-tab {
    background: var(--bg-subtle);
    border: 1px solid var(--border);
    color: var(--muted);
    border-radius: 4px;
    padding: 6px 12px;
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
  }
  .patch-tab.active {
    background: var(--bg);
    color: var(--fg);
    border-color: var(--link);
    font-weight: 600;
  }
  .gate-strip {
    display: flex;
    gap: 14px;
    flex-wrap: wrap;
    font-family: var(--mono);
    font-size: 11px;
    padding: 8px 10px;
    background: var(--bg-subtle);
    border: 1px solid var(--border);
    border-bottom: none;
    border-radius: 4px 4px 0 0;
  }
  .gate-ok { color: var(--ok); }
  .gate-fail { color: var(--sev-critical); }

  .diff-view {
    margin: 0;
    padding: 10px 0;
    border: 1px solid var(--border);
    border-radius: 0 0 4px 4px;
    background: var(--bg);
    font-family: var(--mono);
    font-size: 12px;
    line-height: 1.5;
    overflow-x: auto;
  }
  .diff-line { padding: 0 12px; white-space: pre; }
  .diff-line.add { background: var(--diff-add-bg); color: var(--diff-add-fg); }
  .diff-line.del { background: var(--diff-del-bg); color: var(--diff-del-fg); }
  .diff-line.hunk { color: var(--muted); font-size: 11px; padding-top: 4px; }

  .patch-summary { font-size: 12.5px; color: var(--muted); margin: 0 0 10px; }
  .patch-footer {
    margin-top: 12px;
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  /* Taint Trace Rail */
  .trace-rail {
    border-left: 1px solid var(--border);
    margin-left: 8px;
    padding-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .trace-node { position: relative; }
  .trace-node::before {
    content: "";
    position: absolute;
    left: -20px;
    top: 5px;
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--muted);
  }
  .trace-node.role-source::before { background: var(--sev-medium); }
  .trace-node.role-call::before { background: var(--link); }
  .trace-node.role-sink::before { background: var(--sev-critical); }
  .trace-head {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    flex-wrap: wrap;
  }
  .trace-role {
    font-family: var(--mono);
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    color: var(--muted);
    min-width: 68px;
  }
  .trace-code {
    margin-top: 3px;
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  /* LLM Verdict Block */
  .verdict-block {
    border-left: 2px solid var(--link);
    padding-left: 14px;
  }
  .verdict-meta { font-family: var(--mono); font-size: 11px; color: var(--muted); margin-bottom: 6px; }
  .verdict-text { font-size: 13px; line-height: 1.55; margin: 0 0 8px; }
  .rag-refs { font-family: var(--mono); font-size: 11px; color: var(--muted); }

  /* Code Slice */
  .code-block {
    margin: 0;
    padding: 12px;
    border: 1px solid var(--border);
    border-radius: 4px;
    background: var(--bg-subtle);
    font-family: var(--mono);
    font-size: 11.5px;
    line-height: 1.5;
    overflow-x: auto;
  }

  /* Maintainability Table */
  table.data-table {
    width: 100%;
    border-collapse: collapse;
    font-variant-numeric: tabular-nums;
    font-size: 12.5px;
  }
  table.data-table th {
    text-align: left;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
  }
  table.data-table td {
    padding: 9px 10px;
    border-bottom: 1px solid var(--border);
    font-family: var(--mono);
    font-size: 12px;
  }
  .exceed { color: var(--sev-critical); font-weight: 700; }
  .empty-state { padding: 48px 20px; text-align: center; color: var(--muted); }
  /* Responsive split when CodeDEE sits in a dedicated half-screen pane */
  @media (max-width: 780px) {
    .workbench { flex-direction: column; }
    .nav-pane { width: 100%; flex: 0 0 220px; border-right: none; border-bottom: 1px solid var(--border); }
    .detail-pane { padding: 14px 16px 32px; }
  }
</style>
</head>
<body>
  <div class="topbar">
    <div class="topbar-left">
      <span class="wordmark">CodeDEE</span>
      <span class="sep">/</span>
      <span class="ws-name" id="ws-name">Loading workspace…</span>
      <div class="seg" role="group" aria-label="Scope">
        <button id="scope-all" class="active" onclick="setScope('all')">All Project Files</button>
        <button id="scope-active" onclick="setScope('active')">Active File</button>
      </div>
    </div>
    <div class="topbar-right">
      <div class="llm-status" id="llm-status" onclick="checkHealth()" title="Click to re-check local Ollama / LM Studio">
        <span class="led" id="llm-led"></span>
        <span id="llm-label">Checking LLM…</span>
      </div>
      <button class="btn btn-sm" onclick="refresh()">Rescan</button>
      <button class="btn btn-sm" onclick="openSettings()">Settings</button>
    </div>
  </div>

  <div class="telemetry" id="telemetry"></div>

  <div class="inline-notice" id="notice">
    <span id="notice-text"></span>
    <button class="btn btn-sm" onclick="hideNotice()">Dismiss</button>
  </div>

  <div class="workbench">
    <aside class="nav-pane">
      <div class="nav-tabs">
        <button class="nav-tab active" id="tab-sec" onclick="setNavMode('security')">Security (0)</button>
        <button class="nav-tab" id="tab-mnt" onclick="setNavMode('maintainability')">Maintainability (0)</button>
      </div>
      <div class="nav-search">
        <input id="filter-input" type="text" placeholder="Filter by CWE, file, or symbol…" oninput="renderAll()" />
      </div>
      <div class="nav-list" id="nav-list"></div>
    </aside>

    <main class="detail-pane">
      <div class="detail-inner" id="detail-root">
        <div class="empty-state">Scanning workspace…</div>
      </div>
    </main>
  </div>

<script>
  const vscode = acquireVsCodeApi();

  const state = {
    report: null,
    health: { online: false, provider: 'ollama', models: [] },
    scope: 'all',          // 'all' | 'active'
    navMode: 'security',   // 'security' | 'maintainability'
    selectedSecId: null,
    selectedMntFile: null,
    busy: {},              // targetId -> { stage, cancelId, startedAt }
    patchResults: {},      // targetId -> { uri, result, selectedOptionIdx }
  };

  let timerHandle = null;

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function refresh() { vscode.postMessage({ type: 'refresh' }); }
  function checkHealth() { vscode.postMessage({ type: 'checkHealth' }); }
  function openSettings() { vscode.postMessage({ type: 'openSettings' }); }
  function openLine(uri, line) { vscode.postMessage({ type: 'openLine', uri, line }); }

  function setScope(s) {
    state.scope = s;
    document.getElementById('scope-all').classList.toggle('active', s === 'all');
    document.getElementById('scope-active').classList.toggle('active', s === 'active');
    renderAll();
  }

  function setNavMode(m) {
    state.navMode = m;
    document.getElementById('tab-sec').classList.toggle('active', m === 'security');
    document.getElementById('tab-mnt').classList.toggle('active', m === 'maintainability');
    renderAll();
  }

  function showNotice(kind, text) {
    const el = document.getElementById('notice');
    el.className = 'inline-notice show ' + kind;
    document.getElementById('notice-text').textContent = text;
  }

  function hideNotice() {
    document.getElementById('notice').className = 'inline-notice';
  }

  function startReview(uri, findingId) {
    state.busy[findingId] = { stage: 'Starting local LLM review…', cancelId: '', startedAt: Date.now() };
    ensureTimer();
    renderDetail();
    vscode.postMessage({ type: 'review', uri, findingId });
  }

  function startSynthesize(uri, targetId, mode) {
    state.busy[targetId] = { stage: 'Generating up to 3 verified patch options (G1/G2/G3)…', cancelId: '', startedAt: Date.now() };
    ensureTimer();
    renderDetail();
    vscode.postMessage({ type: 'synthesize', uri, targetId, mode });
  }

  function cancelBusy(targetId) {
    const b = state.busy[targetId];
    vscode.postMessage({ type: 'cancel', cancelId: b ? b.cancelId : '' });
    if (b) {
      b.stage = 'Cancelling…';
      renderDetail();
    }
  }

  function selectPatchOption(targetId, idx) {
    const entry = state.patchResults[targetId];
    if (!entry) return;
    entry.selectedOptionIdx = idx;
    renderDetail();
    const res = entry.result;
    const opt = (res.options || [])[idx];
    if (opt) {
      vscode.postMessage({
        type: 'syncDiff',
        uri: entry.uri,
        filePath: res.file_path,
        startLine: res.start_line,
        endLine: res.end_line,
        patchedCode: opt.patched_code,
        patchedFull: opt.patched_full,
        label: opt.label,
        targetId,
        optionNumber: idx + 1,
      });
    }
  }

  function discardPatches(targetId) {
    delete state.patchResults[targetId];
    renderDetail();
    vscode.postMessage({ type: 'discardDiff', targetId });
  }

  function applySelectedPatch(targetId) {
    const entry = state.patchResults[targetId];
    if (!entry) return;
    const res = entry.result;
    const opt = (res.options || [])[entry.selectedOptionIdx || 0];
    if (!opt) return;
    vscode.postMessage({
      type: 'applyPatch',
      uri: entry.uri,
      filePath: res.file_path,
      startLine: res.start_line,
      endLine: res.end_line,
      patchedCode: opt.patched_code,
      patchedFull: opt.patched_full,
    });
    delete state.patchResults[targetId];
  }

  function openDiffForSelected(targetId) {
    const entry = state.patchResults[targetId];
    if (!entry) return;
    const res = entry.result;
    const selIdx = entry.selectedOptionIdx || 0;
    const opt = (res.options || [])[selIdx];
    if (!opt) return;
    vscode.postMessage({
      type: 'openDiff',
      uri: entry.uri,
      filePath: res.file_path,
      startLine: res.start_line,
      endLine: res.end_line,
      patchedCode: opt.patched_code,
      patchedFull: opt.patched_full,
      label: opt.label,
      targetId,
      optionNumber: selIdx + 1,
    });
  }

  function ignoreFinding(uri, findingId) {
    vscode.postMessage({ type: 'ignore', uri, findingId });
  }

  function ensureTimer() {
    if (timerHandle) return;
    timerHandle = setInterval(() => {
      if (Object.keys(state.busy).length === 0) {
        clearInterval(timerHandle);
        timerHandle = null;
        return;
      }
      document.querySelectorAll('[data-timer-for]').forEach((el) => {
        const b = state.busy[el.dataset.timerFor];
        if (b) el.textContent = ((Date.now() - b.startedAt) / 1000).toFixed(1) + 's';
      });
    }, 200);
  }

  function filteredSecurity() {
    if (!state.report) return [];
    const q = (document.getElementById('filter-input').value || '').toLowerCase().trim();
    return (state.report.security || []).filter((f) => {
      if (state.scope === 'active' && state.report.active_file && f.file_path !== state.report.active_file) {
        return false;
      }
      if (!q) return true;
      return (
        f.cwe_id.toLowerCase().includes(q) ||
        f.name.toLowerCase().includes(q) ||
        f.file_path.toLowerCase().includes(q) ||
        f.catalogue_id.toLowerCase().includes(q)
      );
    });
  }

  function filteredMntFiles() {
    if (!state.report) return [];
    const q = (document.getElementById('filter-input').value || '').toLowerCase().trim();
    return (state.report.maintainability_files || []).filter((m) => {
      if (state.scope === 'active' && state.report.active_file && m.file_path !== state.report.active_file) {
        return false;
      }
      if (!q) return true;
      return m.file_path.toLowerCase().includes(q) || m.language.toLowerCase().includes(q);
    });
  }

  function renderDiffHtml(unifiedDiff) {
    if (!unifiedDiff) return '<div class="diff-line">No diff lines.</div>';
    return unifiedDiff.split(/\\r?\\n/).map((line) => {
      let cls = '';
      if (line.startsWith('+') && !line.startsWith('+++')) cls = 'add';
      else if (line.startsWith('-') && !line.startsWith('---')) cls = 'del';
      else if (line.startsWith('@@') || line.startsWith('---') || line.startsWith('+++')) cls = 'hunk';
      return '<div class="diff-line ' + cls + '">' + esc(line || ' ') + '</div>';
    }).join('');
  }

  function renderPatchPicker(targetId) {
    const entry = state.patchResults[targetId];
    if (!entry) return '';
    const res = entry.result;
    const opts = res.options || [];
    if (!opts.length) {
      return '<div class="section"><div class="section-label"><span>Verified Auto-Fix (3-Gate)</span></div>' +
        '<p class="patch-summary">' + esc(res.message || 'No patch passed all 3 gates.') + '</p>' +
        '<button class="btn btn-sm" onclick="discardPatches(\\'' + esc(targetId) + '\\')">Dismiss</button></div>';
    }
    const selIdx = Math.min(entry.selectedOptionIdx || 0, opts.length - 1);
    const activeOpt = opts[selIdx];

    const tabsHtml = opts.map((o, i) =>
      '<button class="patch-tab ' + (i === selIdx ? 'active' : '') + '" onclick="selectPatchOption(\\'' + esc(targetId) + '\\', ' + i + ')">' +
      'Option ' + (i + 1) + ' · ' + esc(o.label) + '</button>'
    ).join('');

    const gatesHtml = (activeOpt.gates || []).map((g) =>
      '<span class="' + (g.passed ? 'gate-ok' : 'gate-fail') + '">' +
      (g.passed ? '✓ ' : '✗ ') + esc(g.gate) + '</span>'
    ).join('') +
      '<span style="margin-left:auto;color:var(--muted)">' + esc(activeOpt.latency_ms) + ' ms</span>';

    const addedImpHtml = (activeOpt.added_imports && activeOpt.added_imports.length)
      ? '<p class="patch-summary" style="color:var(--diff-add-fg)">+ Auto-added imports: <code>' + activeOpt.added_imports.map(esc).join(', ') + '</code></p>'
      : '';

    return '<div class="section">' +
      '<div class="section-label"><span>Verified Patch Options (' + opts.length + ' passed G1/G2/G3)</span></div>' +
      '<div class="patch-tabs">' + tabsHtml + '</div>' +
      '<p class="patch-summary">' + esc(activeOpt.summary) + '</p>' +
      addedImpHtml +
      '<div class="gate-strip">' + gatesHtml + '</div>' +
      '<div class="diff-view">' + renderDiffHtml(activeOpt.unified_diff) + '</div>' +
      '<div class="patch-footer">' +
        '<button class="btn btn-primary" onclick="applySelectedPatch(\\'' + esc(targetId) + '\\')">Apply Option ' + (selIdx + 1) + '</button>' +
        '<button class="btn" onclick="openDiffForSelected(\\'' + esc(targetId) + '\\')">Open in Editor Diff</button>' +
        '<button class="btn" onclick="discardPatches(\\'' + esc(targetId) + '\\')">Discard</button>' +
      '</div>' +
    '</div>';
  }

  function renderThinkingBar(targetId) {
    const b = state.busy[targetId];
    if (!b) return '';
    const elapsed = ((Date.now() - b.startedAt) / 1000).toFixed(1) + 's';
    return '<div class="thinking-bar">' +
      '<div class="thinking-left">' +
        '<span class="pulse-ring"></span>' +
        '<div><div class="thinking-text">' + esc(b.stage) + '</div>' +
        '<div class="thinking-timer" data-timer-for="' + esc(targetId) + '">' + elapsed + '</div></div>' +
      '</div>' +
      '<button class="btn btn-sm btn-danger" onclick="cancelBusy(\\'' + esc(targetId) + '\\')">Cancel</button>' +
    '</div>';
  }

  function renderHeaderAndTelemetry() {
    const h = state.health || {};
    document.getElementById('llm-led').className = 'led' + (h.online ? ' on' : '');
    document.getElementById('llm-label').textContent = h.online
      ? (h.provider + ' · online')
      : 'LLM offline (symbolic)';

    if (!state.report) return;
    document.getElementById('ws-name').textContent = state.report.workspace_name || 'Workspace';
    const s = state.report.summary || {};
    document.getElementById('telemetry').innerHTML =
      '<div class="metric-inline"><span class="k">Security</span><span class="v ' + (s.security_total ? 'danger' : 'ok') + '">' + (s.security_total || 0) + '</span><span class="k">(' + (s.critical_high || 0) + ' crit/high)</span></div>' +
      '<div class="metric-inline"><span class="k">Verified</span><span class="v">' + (s.llm_confirmed || 0) + '</span></div>' +
      '<div class="metric-inline"><span class="k">Mnt Warnings</span><span class="v">' + (s.mnt_warnings || 0) + '</span></div>' +
      '<div class="metric-inline"><span class="k">Files</span><span class="v">' + (s.files || 0) + '</span></div>' +
      '<div class="metric-inline"><span class="k">SLOC</span><span class="v">' + (s.total_sloc || 0) + '</span></div>' +
      '<div class="metric-inline"><span class="k">Avg Comments</span><span class="v">' + (s.avg_comment_density ?? 0) + '%</span></div>';
  }

  function renderNavList() {
    const sec = filteredSecurity();
    const mntFiles = filteredMntFiles();
    document.getElementById('tab-sec').textContent = 'Security (' + sec.length + ')';
    document.getElementById('tab-mnt').textContent = 'Maintainability (' + mntFiles.length + ')';

    const listEl = document.getElementById('nav-list');
    if (state.navMode === 'security') {
      if (!sec.length) {
        listEl.innerHTML = '<div class="empty-state">No security findings in scope.</div>';
        return;
      }
      if (!state.selectedSecId || !sec.some((f) => f.finding_id === state.selectedSecId)) {
        state.selectedSecId = sec[0].finding_id;
      }
      listEl.innerHTML = sec.map((f) => {
        const sel = f.finding_id === state.selectedSecId ? ' selected' : '';
        const isBusy = !!state.busy[f.finding_id];
        const statusTxt = isBusy
          ? 'working…'
          : f.status === 'llm_confirmed' ? 'confirmed' : f.status === 'cleared_safe' ? 'safe' : 'symbolic';
        return '<div class="list-row sev-' + esc(f.severity) + sel + '" onclick="selectSec(\\'' + esc(f.finding_id) + '\\')">' +
          '<div class="row-top"><span class="row-cwe">' + esc(f.cwe_id) + '</span><span class="row-status">' + statusTxt + '</span></div>' +
          '<div class="row-title">' + esc(f.name) + '</div>' +
          '<div class="row-meta"><span>' + esc(f.file_path) + ':' + f.start_line + '</span><span>' + esc(f.language) + '</span></div>' +
        '</div>';
      }).join('');
    } else {
      if (!mntFiles.length) {
        listEl.innerHTML = '<div class="empty-state">No measured files in scope.</div>';
        return;
      }
      if (!state.selectedMntFile || !mntFiles.some((m) => m.file_path === state.selectedMntFile)) {
        state.selectedMntFile = mntFiles[0].file_path;
      }
      listEl.innerHTML = mntFiles.map((m) => {
        const sel = m.file_path === state.selectedMntFile ? ' selected' : '';
        const wCount = (m.warnings || []).length;
        return '<div class="list-row ' + (wCount ? 'sev-medium' : '') + sel + '" onclick="selectMnt(\\'' + esc(m.file_path) + '\\')">' +
          '<div class="row-top"><span class="row-cwe">' + esc(m.file_path) + '</span><span class="row-status">' + wCount + ' warn</span></div>' +
          '<div class="row-meta"><span>' + m.sloc + ' SLOC · ' + (m.functions || []).length + ' fn</span><span>Ce ' + m.ce + ' / Ca ' + m.ca + '</span></div>' +
        '</div>';
      }).join('');
    }
  }

  function selectSec(fid) {
    state.selectedSecId = fid;
    renderNavList();
    renderDetail();
  }

  function selectMnt(fp) {
    state.selectedMntFile = fp;
    renderNavList();
    renderDetail();
  }

  function renderDetail() {
    const root = document.getElementById('detail-root');
    if (!state.report) {
      root.innerHTML = '<div class="empty-state">Scanning workspace…</div>';
      return;
    }

    if (state.navMode === 'security') {
      const sec = filteredSecurity();
      const f = sec.find((x) => x.finding_id === state.selectedSecId);
      if (!f) {
        root.innerHTML = '<div class="empty-state">Select a finding on the left to inspect its dataflow trace, run local LLM review, or generate 3 verified patch options.</div>';
        return;
      }
      const isBusy = !!state.busy[f.finding_id];
      const owasp = f.owasp_web || f.owasp_llm || '';

      const traceHtml = (f.taint_path && f.taint_path.length)
        ? '<div class="section"><div class="section-label"><span>Dataflow Trace (' + f.taint_path.length + ' steps)</span></div>' +
          '<div class="trace-rail">' + f.taint_path.map((s) =>
            '<div class="trace-node role-' + esc(s.role) + '">' +
              '<div class="trace-head">' +
                '<span class="trace-role">' + esc(s.role) + '</span>' +
                '<button class="link-mono" onclick="openLine(\\'' + esc(s.file_uri || f.file_uri) + '\\', ' + s.line + ')">' + esc(s.file_path) + ':' + s.line + '</button>' +
                '<span style="font-family:var(--mono);font-size:11.5px">' + esc(s.symbol) + '</span>' +
              '</div>' +
              '<div class="trace-code">' + esc(s.snippet) + '</div>' +
            '</div>'
          ).join('') + '</div></div>'
        : '';

      const verdictHtml = (f.verdict && f.verdict.reason)
        ? '<div class="section"><div class="section-label"><span>Neural Oracle Verdict</span><span>' + (f.latency_ms ? f.latency_ms + ' ms' : '') + '</span></div>' +
          '<div class="verdict-block">' +
            '<div class="verdict-meta">' + esc(f.verdict.cwe_id) + ' · status: ' + esc(f.status) + '</div>' +
            '<p class="verdict-text">' + esc(f.verdict.reason) + '</p>' +
            (f.retrieved_cards && f.retrieved_cards.length
              ? '<div class="rag-refs">RAG D2 Context: ' + f.retrieved_cards.map((c) => esc(c.cwe_id)).join(' · ') + '</div>'
              : '') +
          '</div></div>'
        : '';

      const sliceHtml = f.code_slice
        ? '<div class="section"><div class="section-label"><span>Program Slice</span></div><pre class="code-block">' + esc(f.code_slice) + '</pre></div>'
        : '';

      root.innerHTML =
        '<div class="detail-header">' +
          '<div class="detail-kicker">' +
            '<span class="sev-tag ' + esc(f.severity) + '">' + esc(f.severity) + '</span>' +
            '<span>·</span><span>' + esc(f.cwe_id) + '</span>' +
            '<span>·</span><span>' + esc(f.catalogue_id) + '</span>' +
            (owasp ? '<span>·</span><span>' + esc(owasp) + '</span>' : '') +
            '<span>·</span><span>CVSS ' + esc(f.cvss_v31_score) + '</span>' +
            '<span>·</span><button class="link-mono" onclick="openLine(\\'' + esc(f.file_uri) + '\\', ' + f.start_line + ')">' + esc(f.file_path) + ':' + f.start_line + '</button>' +
          '</div>' +
          '<h1 class="detail-title">' + esc(f.name) + '</h1>' +
          '<p class="detail-desc">' + esc(f.message) + '</p>' +
          '<div class="toolbar">' +
            '<button class="btn" ' + (isBusy ? 'disabled' : '') + ' onclick="startReview(\\'' + esc(f.file_uri) + '\\', \\'' + esc(f.finding_id) + '\\')">Review with Local LLM</button>' +
            '<button class="btn btn-primary" ' + (isBusy ? 'disabled' : '') + ' onclick="startSynthesize(\\'' + esc(f.file_uri) + '\\', \\'' + esc(f.finding_id) + '\\', \\'security\\')">Generate 3 Verified Patches</button>' +
            '<button class="btn" onclick="ignoreFinding(\\'' + esc(f.file_uri) + '\\', \\'' + esc(f.finding_id) + '\\')">Ignore</button>' +
          '</div>' +
          renderThinkingBar(f.finding_id) +
        '</div>' +
        renderPatchPicker(f.finding_id) +
        verdictHtml +
        traceHtml +
        sliceHtml;
    } else {
      const mntFiles = filteredMntFiles();
      const m = mntFiles.find((x) => x.file_path === state.selectedMntFile);
      if (!m) {
        root.innerHTML = '<div class="empty-state">Select a file on the left to inspect ISO/IEC 25010 maintainability metrics.</div>';
        return;
      }

      const warnHtml = (m.warnings || []).map((w) => {
        const isBusy = !!state.busy[w.warning_id];
        return '<div class="section">' +
          '<div class="detail-kicker"><span class="sev-tag medium">' + esc(w.metric) + '</span><span>·</span><span>L' + w.start_line + '</span></div>' +
          '<p class="detail-desc" style="margin-bottom:8px">' + esc(w.message) + '</p>' +
          '<div class="toolbar">' +
            (w.can_refactor ? '<button class="btn btn-primary btn-sm" ' + (isBusy ? 'disabled' : '') + ' onclick="startSynthesize(\\'' + esc(m.file_uri) + '\\', \\'' + esc(w.warning_id) + '\\', \\'refactor\\')">Generate 3 Refactors</button>' : '') +
            '<button class="btn btn-sm" onclick="ignoreFinding(\\'' + esc(m.file_uri) + '\\', \\'' + esc(w.warning_id) + '\\')">Ignore</button>' +
          '</div>' +
          renderThinkingBar(w.warning_id) +
          renderPatchPicker(w.warning_id) +
        '</div>';
      }).join('');

      const rows = (m.functions || []).map((fn) => {
        const ccEx = fn.cyclomatic > m.thresholds.cyclomatic ? 'exceed' : '';
        const cogEx = (fn.cognitive ?? 0) > m.thresholds.cognitive ? 'exceed' : '';
        const slocEx = fn.sloc > m.thresholds.function_sloc ? 'exceed' : '';
        const parEx = fn.params > m.thresholds.params ? 'exceed' : '';
        return '<tr>' +
          '<td><button class="link-mono" onclick="openLine(\\'' + esc(m.file_uri) + '\\', ' + fn.start_line + ')">' + esc(fn.name) + '()</button></td>' +
          '<td class="' + ccEx + '">' + fn.cyclomatic + ' / ' + m.thresholds.cyclomatic + '</td>' +
          '<td class="' + cogEx + '">' + (fn.cognitive ?? '—') + ' / ' + m.thresholds.cognitive + '</td>' +
          '<td class="' + slocEx + '">' + fn.sloc + ' / ' + m.thresholds.function_sloc + '</td>' +
          '<td class="' + parEx + '">' + fn.params + ' / ' + m.thresholds.params + '</td>' +
        '</tr>';
      }).join('');

      root.innerHTML =
        '<div class="detail-header">' +
          '<div class="detail-kicker"><span>' + esc(m.language) + '</span><span>·</span><span>' + m.sloc + ' SLOC</span><span>·</span><span>Ce ' + m.ce + ' / Ca ' + m.ca + '</span><span>·</span><span>Comments ' + m.comment_density + '% (' + esc(m.comment_density_label) + ')</span><span>·</span><span>Dup Blocks ' + m.duplicated_blocks + '</span></div>' +
          '<h1 class="detail-title">' + esc(m.file_path) + '</h1>' +
        '</div>' +
        warnHtml +
        '<div class="section"><div class="section-label"><span>Function Metrics (Alves / Vale Table 5.2)</span></div>' +
          (rows
            ? '<table class="data-table"><thead><tr><th>Function</th><th>Cyclomatic</th><th>Cognitive</th><th>SLOC</th><th>Params</th></tr></thead><tbody>' + rows + '</tbody></table>'
            : '<div class="empty-state">No functions in this file.</div>') +
        '</div>';
    }
  }

  function renderAll() {
    renderHeaderAndTelemetry();
    renderNavList();
    renderDetail();
  }

  window.addEventListener('message', (event) => {
    const msg = event.data;
    if (msg.type === 'workspaceReport') {
      state.report = msg.report;
      renderAll();
    } else if (msg.type === 'health') {
      state.health = msg.health;
      renderHeaderAndTelemetry();
    } else if (msg.type === 'progress') {
      if (!msg.stage) {
        delete state.busy[msg.targetId];
      } else {
        const existing = state.busy[msg.targetId];
        state.busy[msg.targetId] = {
          stage: msg.stage,
          cancelId: msg.cancelId || (existing ? existing.cancelId : ''),
          startedAt: existing ? existing.startedAt : Date.now(),
        };
        ensureTimer();
      }
      renderNavList();
      renderDetail();
    } else if (msg.type === 'patchResult') {
      delete state.busy[msg.targetId];
      state.patchResults[msg.targetId] = {
        uri: msg.uri,
        result: msg.result,
        selectedOptionIdx: 0,
      };
      renderNavList();
      renderDetail();
    } else if (msg.type === 'clearPatchResult') {
      delete state.patchResults[msg.targetId];
      renderNavList();
      renderDetail();
    } else if (msg.type === 'notice') {
      showNotice(msg.kind || 'info', msg.text || '');
    }
  });

  vscode.postMessage({ type: 'ready' });
</script>
</body>
</html>`;
  }
}
