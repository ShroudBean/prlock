function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/**
 * Render reports as a standalone, offline, zero-dependency HTML dashboard.
 * Graphite neutral surfaces, tabular figures, semantic severity dots, expandable remediation rows.
 * @param {Array<any>} reports
 * @param {{ version?: string }} [options]
 * @returns {string}
 */
export function formatHtml(reports, options = {}) {
  const version = options.version ?? '0.3.0';
  const generatedAt = new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC';

  const totals = { critical: 0, high: 0, medium: 0, low: 0, total: 0, scanned: 0, clean: 0 };
  const byEco = new Map();
  const flatFindings = [];

  for (let ri = 0; ri < reports.length; ri++) {
    const r = reports[ri];
    totals.scanned += r.summary?.unchanged ?? 0;
    if ((r.findings?.length ?? 0) === 0) totals.clean++;
    const eco = r.ecosystem ?? 'other';
    const ecoRec = byEco.get(eco) ?? { ecosystem: eco, files: 0, findings: 0, criticalHigh: 0 };
    ecoRec.files++;
    ecoRec.findings += r.findings?.length ?? 0;
    for (const f of r.findings ?? []) {
      totals.total++;
      if (totals[f.severity] !== undefined) totals[f.severity]++;
      if (f.severity === 'critical' || f.severity === 'high') ecoRec.criticalHigh++;
      flatFindings.push({
        id: `${ri}-${flatFindings.length}`,
        reportIndex: ri,
        file: f.file ?? r.file,
        ecosystem: f.ecosystem ?? eco,
        ruleId: f.ruleId,
        severity: f.severity,
        title: f.title,
        packageName: f.packageName,
        fromVersion: f.fromVersion ?? null,
        toVersion: f.toVersion ?? null,
        message: f.message,
        hint: f.hint,
        resolved: f.resolved ?? null,
        advisoryId: f.advisoryId ?? null,
        kev: Boolean(f.kev),
        epss: f.epss ?? null,
        fixedVersion: f.fixedVersion ?? null,
        line: f.line ?? null,
      });
    }
    byEco.set(eco, ecoRec);
  }

  const payload = {
    version,
    generatedAt,
    totals,
    ecosystems: [...byEco.values()].sort((a, b) => b.findings - a.findings || a.ecosystem.localeCompare(b.ecosystem)),
    reports: reports.map((r, i) => ({
      index: i,
      file: r.file,
      ecosystem: r.ecosystem,
      mode: r.mode,
      baseRef: r.baseRef ?? null,
      headRef: r.headRef ?? null,
      scanned: r.summary?.unchanged ?? 0,
      count: r.findings?.length ?? 0,
      added: r.summary?.added ?? 0,
      removed: r.summary?.removed ?? 0,
      upgraded: r.summary?.upgraded ?? 0,
      downgraded: r.summary?.downgraded ?? 0,
      modified: r.summary?.modified ?? 0,
      changes: (r.changes ?? []).slice(0, 200),
      totalChanges: r.changes?.length ?? 0,
    })),
    findings: flatFindings,
  };

  const titleText = reports.length === 1 ? `prlock report — ${reports[0].file}` : 'prlock security report';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(titleText)}</title>
<style>
  :root {
    --sidebar: #0f0f10;
    --bg: #141415;
    --card: #19191b;
    --raised: #232325;
    --hairline: rgba(237, 237, 237, 0.08);
    --hairline-strong: rgba(237, 237, 237, 0.14);
    --text: #ededed;
    --text-2: #a1a1a6;
    --text-3: #85858b;
    --accent: #4cc38a;
    --accent-ink: #0c1f15;
    --sev-critical: #e5484d;
    --sev-high: #e87a4c;
    --sev-medium: #d9a441;
    --sev-low: #5ca4e6;
    --shadow: none;
    --sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    --ease: cubic-bezier(0.22, 1, 0.36, 1);
  }
  [data-theme="light"] {
    --sidebar: #f4f4f5;
    --bg: #fafafa;
    --card: #ffffff;
    --raised: #f4f4f5;
    --hairline: rgba(23, 23, 23, 0.08);
    --hairline-strong: rgba(23, 23, 23, 0.16);
    --text: #171717;
    --text-2: #525252;
    --text-3: #737373;
    --accent: #16a34a;
    --accent-ink: #ffffff;
    --sev-critical: #dc2626;
    --sev-high: #c2410c;
    --sev-medium: #a16207;
    --sev-low: #1d4ed8;
    --shadow: 0 1px 2px rgba(0, 0, 0, 0.05);
  }
  *, *::before, *::after { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 20px;
    -webkit-font-smoothing: antialiased;
  }
  .shell {
    display: grid;
    grid-template-columns: 260px minmax(0, 1fr);
    min-height: 100vh;
  }
  .sidebar {
    background: var(--sidebar);
    border-right: 1px solid var(--hairline);
    padding: 20px 16px;
    display: flex;
    flex-direction: column;
    gap: 24px;
    position: sticky;
    top: 0;
    height: 100vh;
    overflow-y: auto;
  }
  .brand {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 0 8px;
  }
  .brand-left {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .brand-mark {
    width: 18px;
    height: 18px;
    color: var(--accent);
    flex-shrink: 0;
  }
  .brand-name {
    font-size: 16px;
    font-weight: 600;
    line-height: 1;
    color: var(--text);
  }
  .brand-ver {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--text-3);
    font-variant-numeric: tabular-nums;
  }
  .nav-group { display: flex; flex-direction: column; gap: 4px; }
  .nav-label {
    font-size: 12px;
    font-weight: 500;
    color: var(--text-3);
    padding: 0 8px 4px;
  }
  .nav-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    height: 32px;
    padding: 0 8px;
    border-radius: 8px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-2);
    font: inherit;
    font-size: 13px;
    cursor: pointer;
    text-align: left;
    transition: background-color 140ms var(--ease), color 140ms var(--ease), border-color 140ms var(--ease);
  }
  .nav-item:hover { background: var(--raised); color: var(--text); }
  .nav-item:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
  .nav-item.active {
    background: var(--raised);
    color: var(--text);
    border-color: var(--hairline-strong);
  }
  .nav-item-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .nav-item-text {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .nav-count {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--text-3);
    font-variant-numeric: tabular-nums;
    flex-shrink: 0;
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 4px;
    flex-shrink: 0;
    background: var(--text-3);
  }
  .dot.critical { background: var(--sev-critical); }
  .dot.high { background: var(--sev-high); }
  .dot.medium { background: var(--sev-medium); }
  .dot.low { background: var(--sev-low); }
  .dot.ok { background: var(--accent); }
  .main {
    padding: 24px 32px 48px;
    max-width: 1440px;
    width: 100%;
    display: flex;
    flex-direction: column;
    gap: 24px;
  }
  .topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
  }
  .title-block h1 {
    margin: 0;
    font-size: 28px;
    font-weight: 500;
    line-height: 1.15;
    letter-spacing: -0.01em;
  }
  .title-meta {
    margin-top: 4px;
    font-size: 13px;
    color: var(--text-2);
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
  }
  .controls {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .search {
    height: 36px;
    width: 240px;
    padding: 0 12px;
    border-radius: 8px;
    border: 1px solid var(--hairline-strong);
    background: var(--card);
    color: var(--text);
    font: inherit;
    font-size: 13px;
    transition: border-color 140ms var(--ease);
  }
  .search::placeholder { color: var(--text-3); }
  .search:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; border-color: transparent; }
  .btn {
    height: 36px;
    padding: 0 12px;
    border-radius: 8px;
    border: 1px solid var(--hairline-strong);
    background: var(--raised);
    color: var(--text);
    font: inherit;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    transition: background-color 140ms var(--ease), border-color 140ms var(--ease), transform 120ms var(--ease);
  }
  .btn:hover { border-color: var(--text-3); }
  .btn:active { transform: scale(0.98); }
  .btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
  .stats {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 16px;
  }
  .stat-card {
    background: var(--card);
    border: 1px solid var(--hairline);
    border-radius: 12px;
    padding: 20px;
    box-shadow: var(--shadow);
  }
  .stat-label {
    font-size: 12px;
    color: var(--text-2);
  }
  .stat-value {
    margin-top: 8px;
    font-size: 32px;
    font-weight: 500;
    line-height: 1;
    font-variant-numeric: tabular-nums;
    color: var(--text);
  }
  .stat-value.accent { color: var(--accent); }
  .stat-value.danger { color: var(--sev-critical); }
  .stat-sub {
    margin-top: 8px;
    font-size: 12px;
    color: var(--text-3);
    font-variant-numeric: tabular-nums;
  }
  .overview-grid {
    display: grid;
    grid-template-columns: minmax(0, 2fr) minmax(260px, 1fr);
    gap: 16px;
  }
  .panel {
    background: var(--card);
    border: 1px solid var(--hairline);
    border-radius: 12px;
    padding: 20px;
    box-shadow: var(--shadow);
  }
  .panel-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 16px;
  }
  .panel-title {
    margin: 0;
    font-size: 14px;
    font-weight: 500;
    color: var(--text);
  }
  .panel-meta {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--text-3);
    font-variant-numeric: tabular-nums;
  }
  .stack-bar {
    height: 20px;
    border-radius: 6px;
    background: var(--raised);
    overflow: hidden;
    display: flex;
    gap: 2px;
  }
  .stack-seg { height: 100%; }
  .stack-seg.critical { background: var(--sev-critical); }
  .stack-seg.high { background: var(--sev-high); }
  .stack-seg.medium { background: var(--sev-medium); }
  .stack-seg.low { background: var(--sev-low); }
  .legend {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
    margin-top: 16px;
  }
  .legend-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 12px;
    border-radius: 8px;
    background: var(--raised);
    border: 1px solid var(--hairline);
    font-size: 12px;
  }
  .legend-left { display: flex; align-items: center; gap: 8px; color: var(--text-2); }
  .legend-val { font-family: var(--mono); color: var(--text); font-variant-numeric: tabular-nums; }
  .eco-list { display: flex; flex-direction: column; gap: 12px; }
  .eco-row { display: flex; flex-direction: column; gap: 4px; }
  .eco-top { display: flex; justify-content: space-between; font-size: 13px; }
  .eco-name { font-family: var(--mono); color: var(--text); }
  .eco-num { font-family: var(--mono); color: var(--text-2); font-variant-numeric: tabular-nums; }
  .eco-track { height: 6px; border-radius: 4px; background: var(--raised); overflow: hidden; }
  .eco-fill { height: 100%; background: var(--accent); border-radius: 4px; }
  .table-wrap { overflow-x: auto; }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  th {
    text-align: left;
    font-weight: 500;
    font-size: 12px;
    color: var(--text-3);
    padding: 8px 12px;
    border-bottom: 1px solid var(--hairline-strong);
    white-space: nowrap;
  }
  td {
    padding: 12px;
    border-bottom: 1px solid var(--hairline);
    vertical-align: top;
    color: var(--text-2);
  }
  tbody tr.finding-row {
    cursor: pointer;
    transition: background-color 120ms var(--ease);
  }
  tbody tr.finding-row:hover { background: var(--raised); }
  tbody tr.finding-row:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  tbody tr.finding-row.open { background: var(--raised); }
  .keycap {
    display: inline-block;
    font-family: var(--mono);
    font-size: 12px;
    line-height: 16px;
    padding: 2px 6px;
    border-radius: 4px;
    background: var(--raised);
    border: 1px solid var(--hairline-strong);
    color: var(--text);
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .sev-cell {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    color: var(--text);
    white-space: nowrap;
  }
  .pkg-name {
    font-family: var(--mono);
    color: var(--text);
    word-break: break-word;
  }
  .meta-tag {
    display: inline-block;
    font-family: var(--mono);
    font-size: 11px;
    line-height: 16px;
    padding: 0 6px;
    border-radius: 4px;
    border: 1px solid var(--hairline-strong);
    color: var(--text-2);
    margin-left: 4px;
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .meta-tag.kev { border-color: var(--sev-critical); color: var(--sev-critical); }
  .detail-row td {
    background: var(--bg);
    padding: 16px 20px;
    border-bottom: 1px solid var(--hairline-strong);
  }
  .detail-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 16px;
  }
  .detail-label {
    font-size: 12px;
    color: var(--text-3);
    margin-bottom: 4px;
  }
  .detail-text {
    color: var(--text);
    font-size: 13px;
    word-break: break-word;
  }
  .detail-mono {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--text-2);
    word-break: break-all;
  }
  .empty {
    padding: 32px 16px;
    text-align: center;
    color: var(--text-2);
  }
  .num-col { text-align: right; font-variant-numeric: tabular-nums; }
  details summary {
    cursor: pointer;
    font-size: 13px;
    font-weight: 500;
    color: var(--text);
    padding: 8px 0;
  }
  .changes-stack { display: flex; flex-direction: column; gap: 8px; }
  @media (max-width: 980px) {
    .shell { grid-template-columns: 1fr; }
    .sidebar { position: static; height: auto; border-right: none; border-bottom: 1px solid var(--hairline); }
    .main { padding: 20px 16px 40px; }
    .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .overview-grid { grid-template-columns: 1fr; }
    .legend { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .search { width: 100%; }
  }
</style>
</head>
<body>
<div class="shell">
  <aside class="sidebar">
    <div class="brand">
      <div class="brand-left">
        <svg class="brand-mark" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z"/>
          <path d="M9.5 12l1.8 1.8 3.2-3.6"/>
        </svg>
        <span class="brand-name">prlock</span>
      </div>
      <span class="brand-ver">v${escapeHtml(version)}</span>
    </div>

    <div class="nav-group" id="sev-nav">
      <div class="nav-label">Severity</div>
    </div>

    <div class="nav-group" id="file-nav">
      <div class="nav-label">Targets</div>
    </div>
  </aside>

  <main class="main">
    <header class="topbar">
      <div class="title-block">
        <h1>Security audit report</h1>
        <div class="title-meta">${escapeHtml(generatedAt)} · ${reports.length} ${reports.length === 1 ? 'target' : 'targets'}</div>
      </div>
      <div class="controls">
        <input id="search-input" class="search" type="search" placeholder="Filter by rule, package, or file" aria-label="Filter findings">
        <button id="theme-toggle" class="btn" type="button">Light theme</button>
      </div>
    </header>

    <section class="stats" id="stats-grid"></section>

    <section class="overview-grid">
      <div class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Severity distribution</h2>
          <span class="panel-meta" id="dist-meta"></span>
        </div>
        <div class="stack-bar" id="stack-bar" role="img" aria-label="Findings broken down by severity"></div>
        <div class="legend" id="dist-legend"></div>
      </div>

      <div class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Targets by ecosystem</h2>
          <span class="panel-meta">${byEco.size} active</span>
        </div>
        <div class="eco-list" id="eco-list"></div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-header">
        <h2 class="panel-title">Findings</h2>
        <span class="panel-meta" id="findings-count"></span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Rule</th>
              <th>Severity</th>
              <th>Package</th>
              <th>Finding</th>
              <th>Target</th>
            </tr>
          </thead>
          <tbody id="findings-body"></tbody>
        </table>
      </div>
    </section>

    <section class="panel" id="changes-panel" hidden>
      <div class="panel-header">
        <h2 class="panel-title">Package changes</h2>
        <span class="panel-meta" id="changes-meta"></span>
      </div>
      <div class="changes-stack" id="changes-stack"></div>
    </section>
  </main>
</div>

<script id="prlock-data" type="application/json">${safeJsonForScript(payload)}</script>
<script>
(() => {
  const data = JSON.parse(document.getElementById('prlock-data').textContent);
  const state = { severity: 'all', reportIndex: 'all', query: '', openId: null };
  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  const themeBtn = document.getElementById('theme-toggle');
  const setTheme = (mode) => {
    if (mode === 'light') {
      document.documentElement.setAttribute('data-theme', 'light');
      themeBtn.textContent = 'Dark theme';
    } else {
      document.documentElement.removeAttribute('data-theme');
      themeBtn.textContent = 'Light theme';
    }
  };
  if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) setTheme('light');
  themeBtn.addEventListener('click', () => {
    setTheme(document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light');
  });

  const statsGrid = document.getElementById('stats-grid');
  const critHigh = data.totals.critical + data.totals.high;
  statsGrid.innerHTML = [
    { label: 'Total findings', value: data.totals.total, sub: data.totals.total === 0 ? 'No risks detected' : data.reports.length + ' scanned targets', cls: data.totals.total === 0 ? 'accent' : '' },
    { label: 'Critical and high', value: critHigh, sub: data.totals.critical + ' critical · ' + data.totals.high + ' high', cls: critHigh > 0 ? 'danger' : 'accent' },
    { label: 'Units scanned', value: data.totals.scanned, sub: 'Packages and IaC files', cls: '' },
    { label: 'Clean targets', value: data.totals.clean, sub: 'of ' + data.reports.length + ' total targets', cls: data.totals.clean === data.reports.length ? 'accent' : '' },
  ].map((s) =>
    '<div class="stat-card">' +
      '<div class="stat-label">' + esc(s.label) + '</div>' +
      '<div class="stat-value ' + s.cls + '">' + s.value.toLocaleString() + '</div>' +
      '<div class="stat-sub">' + esc(s.sub) + '</div>' +
    '</div>'
  ).join('');

  const distMeta = document.getElementById('dist-meta');
  distMeta.textContent = data.totals.total.toLocaleString() + ' total';
  const stackBar = document.getElementById('stack-bar');
  const distLegend = document.getElementById('dist-legend');
  const sevs = ['critical', 'high', 'medium', 'low'];
  if (data.totals.total > 0) {
    stackBar.innerHTML = sevs
      .filter((s) => data.totals[s] > 0)
      .map((s) => '<div class="stack-seg ' + s + '" style="width:' + ((data.totals[s] / data.totals.total) * 100).toFixed(2) + '%"></div>')
      .join('');
  } else {
    stackBar.innerHTML = '<div class="stack-seg" style="width:100%;background:var(--accent)"></div>';
  }
  distLegend.innerHTML = sevs.map((s) =>
    '<div class="legend-item">' +
      '<span class="legend-left"><span class="dot ' + s + '"></span>' + s.charAt(0).toUpperCase() + s.slice(1) + '</span>' +
      '<span class="legend-val">' + data.totals[s].toLocaleString() + '</span>' +
    '</div>'
  ).join('');

  const ecoList = document.getElementById('eco-list');
  const maxEco = Math.max(1, ...data.ecosystems.map((e) => e.findings));
  ecoList.innerHTML = data.ecosystems.length === 0
    ? '<div class="empty">No targets scanned</div>'
    : data.ecosystems.map((e) =>
      '<div class="eco-row">' +
        '<div class="eco-top"><span class="eco-name">' + esc(e.ecosystem) + '</span><span class="eco-num">' + e.findings + ' risks · ' + e.files + ' files</span></div>' +
        '<div class="eco-track"><div class="eco-fill" style="width:' + (e.findings === 0 ? 4 : Math.max(4, Math.round((e.findings / maxEco) * 100))) + '%"></div></div>' +
      '</div>'
    ).join('');

  function renderNav() {
    const sevNav = document.getElementById('sev-nav');
    const sevItems = [{ key: 'all', label: 'All findings', count: data.totals.total, dot: '' }].concat(
      sevs.map((s) => ({ key: s, label: s.charAt(0).toUpperCase() + s.slice(1), count: data.totals[s], dot: s }))
    );
    sevNav.innerHTML = '<div class="nav-label">Severity</div>' + sevItems.map((it) =>
      '<button type="button" class="nav-item ' + (state.severity === it.key ? 'active' : '') + '" data-sev="' + it.key + '">' +
        '<span class="nav-item-left">' + (it.dot ? '<span class="dot ' + it.dot + '"></span>' : '') + '<span class="nav-item-text">' + esc(it.label) + '</span></span>' +
        '<span class="nav-count">' + it.count.toLocaleString() + '</span>' +
      '</button>'
    ).join('');
    sevNav.querySelectorAll('button').forEach((btn) => {
      btn.addEventListener('click', () => { state.severity = btn.dataset.sev; renderNav(); renderFindings(); });
    });

    const fileNav = document.getElementById('file-nav');
    const fileItems = [{ key: 'all', label: 'All targets', count: data.reports.length, ok: data.totals.total === 0 }].concat(
      data.reports.map((r) => ({ key: String(r.index), label: r.file, count: r.count, ok: r.count === 0 }))
    );
    fileNav.innerHTML = '<div class="nav-label">Targets</div>' + fileItems.map((it) =>
      '<button type="button" class="nav-item ' + (String(state.reportIndex) === it.key ? 'active' : '') + '" data-file="' + esc(it.key) + '" title="' + esc(it.label) + '">' +
        '<span class="nav-item-left"><span class="dot ' + (it.ok ? 'ok' : '') + '"></span><span class="nav-item-text">' + esc(it.label) + '</span></span>' +
        '<span class="nav-count">' + it.count.toLocaleString() + '</span>' +
      '</button>'
    ).join('');
    fileNav.querySelectorAll('button').forEach((btn) => {
      btn.addEventListener('click', () => { state.reportIndex = btn.dataset.file; renderNav(); renderFindings(); });
    });
  }

  function renderFindings() {
    const q = state.query.trim().toLowerCase();
    const filtered = data.findings.filter((f) => {
      if (state.severity !== 'all' && f.severity !== state.severity) return false;
      if (state.reportIndex !== 'all' && String(f.reportIndex) !== state.reportIndex) return false;
      if (q) {
        const hay = (f.ruleId + ' ' + f.packageName + ' ' + f.message + ' ' + f.file + ' ' + (f.advisoryId ?? '')).toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    document.getElementById('findings-count').textContent = filtered.length.toLocaleString() + ' shown';
    const tbody = document.getElementById('findings-body');
    if (filtered.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty">No matching findings</td></tr>';
      return;
    }

    const rows = [];
    for (const f of filtered) {
      const open = state.openId === f.id;
      const tags = [];
      if (f.kev) tags.push('<span class="meta-tag kev">KEV</span>');
      if (f.epss != null) tags.push('<span class="meta-tag">EPSS ' + (f.epss * 100).toFixed(1) + '%</span>');
      if (f.fixedVersion) tags.push('<span class="meta-tag">fix ' + esc(f.fixedVersion) + '</span>');

      rows.push(
        '<tr class="finding-row ' + (open ? 'open' : '') + '" tabindex="0" data-id="' + esc(f.id) + '" aria-expanded="' + open + '">' +
          '<td><span class="keycap">' + esc(f.ruleId) + '</span></td>' +
          '<td><span class="sev-cell"><span class="dot ' + esc(f.severity) + '"></span>' + esc(f.severity.charAt(0).toUpperCase() + f.severity.slice(1)) + '</span></td>' +
          '<td class="pkg-name">' + esc(f.packageName) + '</td>' +
          '<td>' + esc(f.message) + tags.join('') + '</td>' +
          '<td class="detail-mono">' + esc(f.file) + (f.line ? ':' + f.line : '') + '</td>' +
        '</tr>'
      );
      if (open) {
        rows.push(
          '<tr class="detail-row"><td colspan="5"><div class="detail-grid">' +
            '<div><div class="detail-label">Remediation</div><div class="detail-text">' + esc(f.hint) + '</div></div>' +
            '<div><div class="detail-label">Rule</div><div class="detail-text">' + esc(f.title) + '</div></div>' +
            '<div><div class="detail-label">Version</div><div class="detail-mono">' + esc(f.fromVersion ? f.fromVersion + ' -> ' + f.toVersion : (f.toVersion ?? 'n/a')) + '</div></div>' +
            (f.resolved ? '<div><div class="detail-label">Source</div><div class="detail-mono">' + esc(f.resolved) + '</div></div>' : '') +
            (f.advisoryId ? '<div><div class="detail-label">Advisory</div><div class="detail-mono">' + esc(f.advisoryId) + '</div></div>' : '') +
          '</div></td></tr>'
        );
      }
    }
    tbody.innerHTML = rows.join('');
    tbody.querySelectorAll('tr.finding-row').forEach((row) => {
      const toggle = () => {
        state.openId = state.openId === row.dataset.id ? null : row.dataset.id;
        renderFindings();
      };
      row.addEventListener('click', toggle);
      row.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
      });
    });
  }

  const withChanges = data.reports.filter((r) => r.totalChanges > 0);
  if (withChanges.length > 0) {
    document.getElementById('changes-panel').hidden = false;
    const totalCh = withChanges.reduce((n, r) => n + r.totalChanges, 0);
    document.getElementById('changes-meta').textContent = totalCh.toLocaleString() + ' total';
    document.getElementById('changes-stack').innerHTML = withChanges.map((r) =>
      '<details><summary>' + esc(r.file) + ' (' + r.totalChanges + ' changes: +' + r.added + ' added, -' + r.removed + ' removed, ' + r.upgraded + ' upgraded, ' + r.downgraded + ' downgraded)</summary>' +
      '<div class="table-wrap"><table><thead><tr><th>Change</th><th>Package</th><th>Version</th></tr></thead><tbody>' +
      r.changes.map((c) => '<tr><td>' + esc(c.kind) + '</td><td class="pkg-name">' + esc(c.name) + '</td><td class="detail-mono">' + esc(c.fromVersion && c.toVersion ? c.fromVersion + ' -> ' + c.toVersion : (c.toVersion ?? c.fromVersion ?? '')) + '</td></tr>').join('') +
      '</tbody></table></div></details>'
    ).join('');
  }

  document.getElementById('search-input').addEventListener('input', (e) => {
    state.query = e.target.value;
    renderFindings();
  });

  renderNav();
  renderFindings();
})();
</script>
</body>
</html>`;
}
