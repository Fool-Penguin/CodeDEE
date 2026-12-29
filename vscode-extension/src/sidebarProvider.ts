import * as vscode from 'vscode';

export interface SidebarHandlers {
  onOpenDashboard?: () => void;
  onRefresh: () => Promise<void>;
  onCheckHealth: () => Promise<void>;
  onReviewFinding: (uri: string, findingId: string) => Promise<void>;
  onSynthesizePatch: (uri: string, targetId: string, mode: 'security' | 'refactor') => Promise<void>;
  onIgnoreFinding: (uri: string, findingId: string) => Promise<void>;
  onOpenLine: (uri: string, line: number) => Promise<void>;
}

/**
 * Unified CodeDEE Sidebar Webview (FR-EXT-04 / T-25).
 * Displays Maintainability scores vs. Table 5.2 limits, Comment Density badge,
 * and Security findings with CWE/OWASP/CVSS, Taint Paths, LLM explanations,
 * and one-click Review / Verified Patch / Ignore actions.
 */
export class CodeDEESidebarProvider implements vscode.WebviewViewProvider {
  public static readonly viewType = 'codedee.sidebar';
  private view?: vscode.WebviewView;
  private lastReport: any = null;
  private lastHealth: any = { online: false, provider: 'ollama', models: [] };

  constructor(private readonly handlers: SidebarHandlers) {}

  resolveWebviewView(webviewView: vscode.WebviewView): void {
    this.view = webviewView;
    webviewView.webview.options = { enableScripts: true };
    webviewView.webview.html = this.renderHtml();

    webviewView.webview.onDidReceiveMessage(async (msg) => {
      switch (msg.type) {
        case 'openDashboard':
          this.handlers.onOpenDashboard?.();
          break;
        case 'refresh':
          await this.handlers.onRefresh();
          break;
        case 'checkHealth':
          await this.handlers.onCheckHealth();
          break;
        case 'review':
          await this.handlers.onReviewFinding(msg.uri, msg.findingId);
          break;
        case 'patch':
          await this.handlers.onSynthesizePatch(msg.uri, msg.targetId, msg.mode || 'security');
          break;
        case 'ignore':
          await this.handlers.onIgnoreFinding(msg.uri, msg.findingId);
          break;
        case 'openLine':
          await this.handlers.onOpenLine(msg.uri, msg.line);
          break;
      }
    });

    // Trigger initial data load when sidebar opens
    void this.handlers.onRefresh();
  }

  public updateReport(report: any): void {
    this.lastReport = report;
    if (this.view) {
      this.view.webview.html = this.renderHtml();
    }
  }

  public updateHealth(health: any): void {
    this.lastHealth = health;
    if (this.view) {
      this.view.webview.html = this.renderHtml();
    }
  }

  private esc(val: unknown): string {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  private renderHtml(): string {
    const h = this.lastHealth || {};
    const healthClass = h.online ? 'pill-ok' : 'pill-warn';
    const healthText = h.online
      ? `${this.esc(h.provider || 'ollama').toUpperCase()} Online`
      : `LLM Offline (Symbolic Mode)`;

    const rep = this.lastReport;
    let bodyHtml = `<div class="empty">Open a Python, JavaScript, or TypeScript file to inspect Maintainability &amp; Security.</div>`;

    if (rep && rep.supported) {
      const mnt = rep.maintainability;
      const sec: any[] = rep.security || [];

      // --- Maintainability Section ---
      let mntHtml = `<div class="card"><div class="section-title">Maintainability (ISO/IEC 25010)</div><div class="muted">No metrics available (file may have syntax errors).</div></div>`;
      if (mnt) {
        const densityClass =
          mnt.comment_density_label === 'low'
            ? 'pill-warn'
            : mnt.comment_density_label === 'high'
            ? 'pill-info'
            : 'pill-ok';

        const fnRows = (mnt.functions || [])
          .map((fn: any) => {
            const ccWarn = fn.cyclomatic > mnt.thresholds.cyclomatic ? 'val-warn' : '';
            const cogWarn = (fn.cognitive ?? 0) > mnt.thresholds.cognitive ? 'val-warn' : '';
            const slocWarn = fn.sloc > mnt.thresholds.function_sloc ? 'val-warn' : '';
            const parWarn = fn.params > mnt.thresholds.params ? 'val-warn' : '';
            return `<tr>
              <td><a href="#" class="link" onclick="openLine('${this.esc(rep.uri)}', ${fn.start_line})">${this.esc(fn.name)}</a></td>
              <td class="${ccWarn}">${fn.cyclomatic}/${mnt.thresholds.cyclomatic}</td>
              <td class="${cogWarn}">${fn.cognitive ?? '-'}/${mnt.thresholds.cognitive}</td>
              <td class="${slocWarn}">${fn.sloc}/${mnt.thresholds.function_sloc}</td>
              <td class="${parWarn}">${fn.params}/${mnt.thresholds.params}</td>
            </tr>`;
          })
          .join('');

        const mntWarnHtml = (mnt.warnings || [])
          .map(
            (w: any) => `<div class="finding-item">
              <div class="row-between">
                <span class="pill pill-warn">${this.esc(w.metric)}</span>
                <span class="muted">L${w.start_line}</span>
              </div>
              <div class="msg">${this.esc(w.message)}</div>
              <div class="actions">
                ${
                  w.can_refactor
                    ? `<button class="btn btn-primary" onclick="patchFinding('${this.esc(rep.uri)}', '${this.esc(w.warning_id)}', 'refactor')">Refactor (3-Gate)</button>`
                    : ''
                }
                <button class="btn" onclick="ignoreFinding('${this.esc(rep.uri)}', '${this.esc(w.warning_id)}')">Ignore</button>
              </div>
            </div>`
          )
          .join('');

        mntHtml = `<div class="card">
          <div class="row-between">
            <div class="section-title">Maintainability</div>
            <span class="pill ${densityClass}">Comments: ${mnt.comment_density}% (${this.esc(mnt.comment_density_label)})</span>
          </div>
          <div class="stats-grid">
            <div class="stat"><div class="stat-label">SLOC</div><div class="stat-val">${mnt.sloc}</div></div>
            <div class="stat"><div class="stat-label">Ce / Ca</div><div class="stat-val">${mnt.ce} / ${mnt.ca}</div></div>
            <div class="stat"><div class="stat-label">Dup Blocks</div><div class="stat-val">${mnt.duplicated_blocks}</div></div>
          </div>
          ${
            fnRows
              ? `<table class="metrics-table">
                  <thead><tr><th>Function</th><th>CC</th><th>Cog</th><th>SLOC</th><th>Par</th></tr></thead>
                  <tbody>${fnRows}</tbody>
                </table>`
              : `<div class="muted">No functions in file.</div>`
          }
          ${mntWarnHtml}
        </div>`;
      }

      // --- Security Section ---
      const secItems = sec
        .map((f: any) => {
          const sevClass = f.severity === 'critical' || f.severity === 'high' ? 'pill-err' : 'pill-warn';
          const statusLabel =
            f.status === 'llm_confirmed'
              ? '<span class="pill pill-err">LLM Confirmed</span>'
              : f.status === 'cleared_safe'
              ? '<span class="pill pill-ok">Cleared Safe</span>'
              : '<span class="pill pill-muted">Symbolic</span>';
          const owasp = f.owasp_web || f.owasp_llm || '';

          const taintHtml =
            f.taint_path && f.taint_path.length
              ? `<details class="taint-box"><summary>Taint Path (${f.taint_path.length} hops)</summary>
                  <ol class="taint-list">
                    ${f.taint_path
                      .map(
                        (s: any) =>
                          `<li><b>[${this.esc(s.role).toUpperCase()}]</b> ${this.esc(s.file_path)}:${s.line} <code>${this.esc(s.symbol)}</code></li>`
                      )
                      .join('')}
                  </ol>
                </details>`
              : '';

          const llmReasonHtml =
            f.verdict && f.verdict.reason
              ? `<div class="llm-box"><b>Local LLM Verdict (${this.esc(f.verdict.cwe_id)}):</b> ${this.esc(f.verdict.reason)}</div>`
              : '';

          return `<div class="finding-item">
            <div class="row-between">
              <div>
                <span class="pill ${sevClass}">${this.esc(f.cwe_id)}</span>
                ${statusLabel}
              </div>
              <a href="#" class="link" onclick="openLine('${this.esc(rep.uri)}', ${f.start_line})">L${f.start_line}</a>
            </div>
            <div class="finding-title">${this.esc(f.name)}</div>
            <div class="muted">${this.esc(f.catalogue_id)} ${owasp ? '· ' + this.esc(owasp) : ''} · CVSS ${this.esc(f.cvss_v31_score)}</div>
            <div class="msg">${this.esc(f.message)}</div>
            ${taintHtml}
            ${llmReasonHtml}
            <div class="actions">
              <button class="btn" onclick="reviewFinding('${this.esc(rep.uri)}', '${this.esc(f.finding_id)}')">Review with LLM</button>
              <button class="btn btn-primary" onclick="patchFinding('${this.esc(rep.uri)}', '${this.esc(f.finding_id)}', 'security')">Generate Verified Patch</button>
              <button class="btn" onclick="ignoreFinding('${this.esc(rep.uri)}', '${this.esc(f.finding_id)}')">Ignore</button>
            </div>
          </div>`;
        })
        .join('');

      const secHtml = `<div class="card">
        <div class="row-between">
          <div class="section-title">Security Findings (${sec.length})</div>
        </div>
        ${secItems || '<div class="muted">No security issues detected in this file.</div>'}
      </div>`;

      bodyHtml = `<div class="file-banner">${this.esc(rep.file_path)}</div>${secHtml}${mntHtml}`;
    }

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<style>
  body { font-family: var(--vscode-font-family); font-size: var(--vscode-font-size); color: var(--vscode-foreground); padding: 8px; margin: 0; }
  .header { display: flex; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 10px; }
  .file-banner { font-weight: 600; font-size: 12px; opacity: 0.9; margin-bottom: 8px; word-break: break-all; }
  .card { background: var(--vscode-sideBarSectionHeader-background); border: 1px solid var(--vscode-panel-border); border-radius: 6px; padding: 10px; margin-bottom: 10px; }
  .section-title { font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.4px; margin-bottom: 6px; }
  .row-between { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
  .stats-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; margin: 8px 0; }
  .stat { background: var(--vscode-editor-background); border-radius: 4px; padding: 6px; text-align: center; }
  .stat-label { font-size: 10px; opacity: 0.75; }
  .stat-val { font-size: 13px; font-weight: 600; margin-top: 2px; }
  .metrics-table { width: 100%; border-collapse: collapse; font-size: 11px; margin-top: 6px; }
  .metrics-table th, .metrics-table td { text-align: left; padding: 4px 3px; border-bottom: 1px solid var(--vscode-panel-border); }
  .val-warn { color: var(--vscode-editorWarning-foreground); font-weight: 700; }
  .finding-item { background: var(--vscode-editor-background); border: 1px solid var(--vscode-panel-border); border-radius: 5px; padding: 8px; margin-top: 8px; }
  .finding-title { font-weight: 600; margin-top: 4px; }
  .msg { margin-top: 4px; font-size: 12px; line-height: 1.4; }
  .muted { font-size: 11px; opacity: 0.75; }
  .pill { display: inline-block; padding: 1px 6px; border-radius: 10px; font-size: 10px; font-weight: 600; }
  .pill-ok { background: #1e4620; color: #89d185; }
  .pill-warn { background: #4d3800; color: #cca700; }
  .pill-err { background: #5a1d1d; color: #f48771; }
  .pill-info { background: #0e3a5c; color: #75beff; }
  .pill-muted { background: var(--vscode-badge-background); color: var(--vscode-badge-foreground); }
  .actions { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 8px; }
  .btn { background: var(--vscode-button-secondaryBackground); color: var(--vscode-button-secondaryForeground); border: none; border-radius: 3px; padding: 4px 8px; font-size: 11px; cursor: pointer; }
  .btn:hover { background: var(--vscode-button-secondaryHoverBackground); }
  .btn-primary { background: var(--vscode-button-background); color: var(--vscode-button-foreground); }
  .btn-primary:hover { background: var(--vscode-button-hoverBackground); }
  .link { color: var(--vscode-textLink-foreground); text-decoration: none; font-size: 11px; }
  .taint-box { margin-top: 6px; font-size: 11px; }
  .taint-list { margin: 4px 0 0 16px; padding: 0; }
  .llm-box { margin-top: 6px; padding: 6px; border-left: 3px solid var(--vscode-textLink-foreground); background: var(--vscode-sideBar-background); font-size: 11px; }
  .empty { opacity: 0.8; padding: 12px 4px; font-size: 12px; }
</style>
</head>
<body>
  <div class="header">
    <span class="pill ${healthClass}" style="cursor:pointer" onclick="checkHealth()" title="Click to re-check local Ollama / LM Studio">${healthText}</span>
    <div style="display:flex;gap:4px">
      <button class="btn btn-primary" onclick="openDashboard()" title="Open full-width CodeDEE Dashboard in an Editor Tab">Open Tab ↗</button>
      <button class="btn" onclick="refresh()">Refresh</button>
    </div>
  </div>
  ${bodyHtml}
<script>
  const vscode = acquireVsCodeApi();
  function openDashboard() { vscode.postMessage({ type: 'openDashboard' }); }
  function refresh() { vscode.postMessage({ type: 'refresh' }); }
  function checkHealth() { vscode.postMessage({ type: 'checkHealth' }); }
  function reviewFinding(uri, findingId) { vscode.postMessage({ type: 'review', uri, findingId }); }
  function patchFinding(uri, targetId, mode) { vscode.postMessage({ type: 'patch', uri, targetId, mode }); }
  function ignoreFinding(uri, findingId) { vscode.postMessage({ type: 'ignore', uri, findingId }); }
  function openLine(uri, line) { vscode.postMessage({ type: 'openLine', uri, line }); }
</script>
</body>
</html>`;
  }
}
