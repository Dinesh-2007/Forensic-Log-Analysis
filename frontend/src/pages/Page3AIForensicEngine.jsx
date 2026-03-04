import React, { useEffect, useState } from 'react';
import { AlertTriangle, Copy, Download, FileText, RefreshCw } from 'lucide-react';
import axios from 'axios';

const API_BASE = 'http://localhost:5006/api';

const DEFAULT_FORM = {
  caseId: '',
  investigators: 'Primary Investigator',
  credentials: 'Digital Forensics Analyst',
  organization: 'WinSentinel Forensic Response Unit',
  jurisdiction: 'United States',
  legalAuthority: 'Internal incident response authorization',
  confidentiality:
    'Confidential: Prepared for legal review and authorized investigative stakeholders only.'
};

const EVIDENCE = [
  { key: 'events', label: 'Event Log Metadata' },
  { key: 'processes', label: 'Process Artifacts' },
  { key: 'network', label: 'Network Artifacts' },
  { key: 'registry', label: 'Registry Artifacts' },
  { key: 'files', label: 'File System Artifacts' },
  { key: 'auth', label: 'Authentication Artifacts' },
  { key: 'system', label: 'System Integrity Artifacts' },
  { key: 'forensic_images', label: 'Forensic Image Artifacts' }
];

const list = (v) => (Array.isArray(v) ? v : []);

const toDate = (v) => {
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
};

const fmt = (v) => {
  const d = v instanceof Date ? v : toDate(v);
  return d ? d.toLocaleString() : 'N/A';
};

const dateOnly = (v) => {
  const d = v instanceof Date ? v : toDate(v);
  return d ? d.toLocaleDateString() : 'N/A';
};

const makeCaseId = () => `CASE_${new Date().toISOString().replace(/\D/g, '').slice(0, 14)}`;

const sev = (v) => {
  const s = String(v || '').toLowerCase();
  if (s.includes('critical') || s.includes('high') || s.includes('error') || s === 'red') return 'high';
  if (s.includes('warning') || s.includes('medium') || s === 'yellow') return 'medium';
  return 'low';
};

const ts = (row) => {
  const vals = [
    row?.Timestamp,
    row?.timestamp,
    row?.FirstSeen,
    row?.first_seen,
    row?.StartTime,
    row?.start_time,
    row?.created,
    row?.created_at,
    row?.last_execution
  ];
  for (let i = 0; i < vals.length; i += 1) {
    const d = toDate(vals[i]);
    if (d) return d;
  }
  return null;
};

const topCounts = (rows, key, n = 5) => {
  const counts = {};
  list(rows).forEach((r) => {
    const value = r?.[key];
    if (value === null || value === undefined || value === '') return;
    const k = String(value);
    counts[k] = (counts[k] || 0) + 1;
  });
  return Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, n)
    .map(([name, count]) => ({ name, count }));
};

const rangeText = (rows) => {
  const dates = list(rows)
    .map((r) => ts(r))
    .filter(Boolean)
    .sort((a, b) => a - b);
  if (!dates.length) return 'N/A';
  return `${fmt(dates[0])} to ${fmt(dates[dates.length - 1])}`;
};

const allWindow = (rowsByType) => {
  const dates = [];
  Object.values(rowsByType).forEach((rows) =>
    list(rows).forEach((r) => {
      const d = ts(r);
      if (d) dates.push(d);
    })
  );
  dates.sort((a, b) => a - b);
  if (!dates.length) return { start: null, end: null, text: 'No timestamped artifacts available.' };
  return {
    start: dates[0],
    end: dates[dates.length - 1],
    text: `${fmt(dates[0])} to ${fmt(dates[dates.length - 1])}`
  };
};

const score = (s) => (s === 'high' ? 3 : s === 'medium' ? 2 : 1);

const clamp = (value, min, max) => Math.max(min, Math.min(max, Number(value || 0)));

const xmlSafe = (value) =>
  String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');

const svgToDataUri = (svgText) => `data:image/svg+xml;charset=UTF-8,${encodeURIComponent(svgText)}`;

const makeRiskGaugeSvg = (riskScore, riskLevel) => {
  const scoreValue = clamp(riskScore, 0, 100);
  const level = String(riskLevel || '').toUpperCase();
  const color = scoreValue >= 70 ? '#ef4444' : scoreValue >= 40 ? '#f59e0b' : '#22c55e';
  const width = 860;
  const height = 230;
  const barX = 70;
  const barY = 118;
  const barWidth = 720;
  const barHeight = 28;
  const fillWidth = Math.round((barWidth * scoreValue) / 100);
  const svg = `
<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
  <defs>
    <linearGradient id="risk-grad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#22c55e"/>
      <stop offset="50%" stop-color="#f59e0b"/>
      <stop offset="100%" stop-color="#ef4444"/>
    </linearGradient>
  </defs>
  <rect x="0" y="0" width="${width}" height="${height}" rx="20" fill="#0f172a"/>
  <text x="${barX}" y="54" fill="#e2e8f0" font-family="Arial, sans-serif" font-size="28" font-weight="700">Neural Risk Gauge</text>
  <text x="${barX}" y="84" fill="#94a3b8" font-family="Arial, sans-serif" font-size="16">Model-assessed compromise probability from current evidence.</text>
  <rect x="${barX}" y="${barY}" width="${barWidth}" height="${barHeight}" rx="14" fill="#1e293b"/>
  <rect x="${barX}" y="${barY}" width="${fillWidth}" height="${barHeight}" rx="14" fill="url(#risk-grad)"/>
  <line x1="${barX + fillWidth}" y1="${barY - 10}" x2="${barX + fillWidth}" y2="${barY + barHeight + 10}" stroke="${color}" stroke-width="4"/>
  <text x="${barX}" y="${barY + 58}" fill="#94a3b8" font-family="Arial, sans-serif" font-size="14">0</text>
  <text x="${barX + barWidth / 2 - 14}" y="${barY + 58}" fill="#94a3b8" font-family="Arial, sans-serif" font-size="14">50</text>
  <text x="${barX + barWidth - 28}" y="${barY + 58}" fill="#94a3b8" font-family="Arial, sans-serif" font-size="14">100</text>
  <text x="${barX + barWidth - 20}" y="60" fill="${color}" text-anchor="end" font-family="Arial, sans-serif" font-size="40" font-weight="700">${scoreValue.toFixed(1)}%</text>
  <text x="${barX + barWidth - 20}" y="88" fill="${color}" text-anchor="end" font-family="Arial, sans-serif" font-size="18" font-weight="600">${xmlSafe(level || 'UNKNOWN')}</text>
</svg>`;
  return svgToDataUri(svg);
};

const makeEvidenceBarsSvg = (summaryRows) => {
  const rows = Array.isArray(summaryRows) ? summaryRows.slice(0, 8) : [];
  const width = 860;
  const height = 360;
  const padL = 72;
  const padR = 30;
  const padTop = 62;
  const padBottom = 90;
  const chartW = width - padL - padR;
  const chartH = height - padTop - padBottom;
  const maxVal = Math.max(1, ...rows.map((r) => Number(r.rows || 0)));
  const slot = rows.length > 0 ? chartW / rows.length : chartW;
  const barW = Math.max(24, slot - 18);
  const bars = rows
    .map((row, idx) => {
      const val = Number(row.rows || 0);
      const h = Math.round((val / maxVal) * chartH);
      const x = padL + idx * slot + (slot - barW) / 2;
      const y = padTop + chartH - h;
      const label = xmlSafe(String(row.category || '').replace(/\s+Artifacts?$/i, '').slice(0, 14));
      const color = idx % 2 === 0 ? '#0ea5e9' : '#14b8a6';
      return `
        <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="8" fill="${color}" />
        <text x="${(x + barW / 2).toFixed(1)}" y="${(y - 8).toFixed(1)}" text-anchor="middle" fill="#cbd5e1" font-family="Arial, sans-serif" font-size="12">${val}</text>
        <text x="${(x + barW / 2).toFixed(1)}" y="${(padTop + chartH + 24).toFixed(1)}" text-anchor="middle" fill="#94a3b8" font-family="Arial, sans-serif" font-size="12">${label}</text>
      `;
    })
    .join('');
  const svg = `
<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
  <rect x="0" y="0" width="${width}" height="${height}" rx="20" fill="#0f172a"/>
  <text x="${padL}" y="36" fill="#e2e8f0" font-family="Arial, sans-serif" font-size="24" font-weight="700">Evidence Coverage</text>
  <text x="${padL}" y="56" fill="#94a3b8" font-family="Arial, sans-serif" font-size="14">Artifact rows by forensic category.</text>
  <line x1="${padL}" y1="${padTop + chartH}" x2="${padL + chartW}" y2="${padTop + chartH}" stroke="#334155" stroke-width="1"/>
  <line x1="${padL}" y1="${padTop}" x2="${padL}" y2="${padTop + chartH}" stroke="#334155" stroke-width="1"/>
  ${bars || `<text x="${width / 2}" y="${height / 2}" text-anchor="middle" fill="#64748b" font-family="Arial, sans-serif" font-size="16">No evidence rows available</text>`}
</svg>`;
  return svgToDataUri(svg);
};

const makeTimelineSequenceSvg = (timelineRows) => {
  const rows = Array.isArray(timelineRows) ? timelineRows.slice(0, 8) : [];
  const width = 860;
  const height = 300;
  const startX = 80;
  const endX = 780;
  const lineY = 150;
  const slot = rows.length > 1 ? (endX - startX) / (rows.length - 1) : 0;
  const points = rows
    .map((row, idx) => {
      const x = rows.length > 1 ? startX + idx * slot : (startX + endX) / 2;
      const severity = String(row.severity || '').toLowerCase();
      const color = severity === 'high' ? '#ef4444' : severity === 'medium' ? '#f59e0b' : '#22c55e';
      const title = xmlSafe(String(row.event || row.event_type || 'Event').slice(0, 28));
      const timeLabel = xmlSafe(fmt(row.timestamp).slice(0, 17));
      return `
        <circle cx="${x.toFixed(1)}" cy="${lineY}" r="11" fill="${color}" />
        <text x="${x.toFixed(1)}" y="${lineY - 20}" text-anchor="middle" fill="#e2e8f0" font-family="Arial, sans-serif" font-size="11">${title}</text>
        <text x="${x.toFixed(1)}" y="${lineY + 30}" text-anchor="middle" fill="#94a3b8" font-family="Arial, sans-serif" font-size="10">${timeLabel}</text>
      `;
    })
    .join('');
  const svg = `
<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
  <rect x="0" y="0" width="${width}" height="${height}" rx="20" fill="#0f172a"/>
  <text x="80" y="42" fill="#e2e8f0" font-family="Arial, sans-serif" font-size="24" font-weight="700">Incident Timeline Sequence</text>
  <text x="80" y="62" fill="#94a3b8" font-family="Arial, sans-serif" font-size="14">Chronological path of notable correlated events.</text>
  <line x1="${startX}" y1="${lineY}" x2="${endX}" y2="${lineY}" stroke="#334155" stroke-width="4"/>
  ${points || `<text x="${width / 2}" y="${height / 2}" text-anchor="middle" fill="#64748b" font-family="Arial, sans-serif" font-size="16">No timeline markers available</text>`}
  <circle cx="90" cy="246" r="6" fill="#ef4444"/><text x="104" y="250" fill="#cbd5e1" font-family="Arial, sans-serif" font-size="12">High</text>
  <circle cx="166" cy="246" r="6" fill="#f59e0b"/><text x="180" y="250" fill="#cbd5e1" font-family="Arial, sans-serif" font-size="12">Medium</text>
  <circle cx="262" cy="246" r="6" fill="#22c55e"/><text x="276" y="250" fill="#cbd5e1" font-family="Arial, sans-serif" font-size="12">Low</text>
</svg>`;
  return svgToDataUri(svg);
};

const buildTimeline = (rowsByType, aiTimeline) => {
  const out = [];
  const add = (when, source, event, severity, interpretation) => {
    const d = toDate(when);
    if (!d) return;
    out.push({ timestamp: d.toISOString(), source, event, severity: sev(severity), interpretation });
  };

  list(rowsByType.events).forEach((r) => {
    const level = sev(r.Level);
    const important = ['4624', '4625', '4688', '4698', '4719', '7045', '1102'].includes(String(r.EventID));
    if (level === 'low' && !important) return;
    add(
      r.Timestamp,
      'Event Logs',
      `EventID ${r.EventID || 'Unknown'} (${r.Source || 'Unknown'})`,
      level,
      `Level ${r.Level || 'N/A'}`
    );
  });

  list(rowsByType.processes).forEach((r) => {
    const a = Number(r.anomalyScore ?? r.AnomalyScore ?? 0);
    if (a < 60) return;
    add(
      r.Timestamp || r.StartTime,
      'Processes',
      `Suspicious process ${r.name || r.ProcessName || 'Unknown'}`,
      a >= 80 ? 'high' : 'medium',
      `Anomaly score ${a}`
    );
  });

  list(rowsByType.network).forEach((r) => {
    const b = Number(r.BeaconScore ?? r.beacon_score ?? 0);
    if (b < 45) return;
    add(
      r.Timestamp || r.FirstSeen,
      'Network',
      `Connection to ${r.RemoteIP || r.remote_ip || 'Unknown'}`,
      b >= 70 ? 'high' : 'medium',
      `Beacon score ${b}`
    );
  });

  list(rowsByType.registry).forEach((r) => {
    const p = Number(r.PersistenceRisk ?? r.persistence_risk ?? 0);
    if (p < 45) return;
    add(
      r.Timestamp,
      'Registry',
      `Key ${r.KeyPath || 'Unknown key'}`,
      p >= 70 ? 'high' : 'medium',
      `Persistence risk ${p}`
    );
  });

  list(rowsByType.auth).forEach((r) => {
    const status = String(r.Status || '').toLowerCase();
    const risk = Number(r.AccountRisk ?? r.account_risk ?? 0);
    if (status !== 'failure' && risk < 45) return;
    add(
      r.Timestamp,
      'Authentication',
      `${status || 'auth'} for ${r.User || 'Unknown user'}`,
      risk >= 70 ? 'high' : 'medium',
      `Account risk ${risk}`
    );
  });

  list(rowsByType.system).forEach((r) => {
    const risk = Number(r.RiskScore ?? r.risk_score ?? 0);
    if (risk < 50) return;
    add(
      r.Timestamp,
      'System',
      `${r.Type || 'System'}: ${r.Action || 'Change'}`,
      risk >= 75 ? 'high' : 'medium',
      `Risk score ${risk}`
    );
  });

  list(aiTimeline).forEach((r) =>
    add(
      r.timestamp,
      'Neural Engine',
      r.event_type || 'Correlated event',
      r.severity || 'medium',
      r.reason || 'Correlation output'
    )
  );

  return out.sort((a, b) => {
    const da = toDate(a.timestamp);
    const db = toDate(b.timestamp);
    if (!da || !db) return 0;
    if (da.getTime() === db.getTime()) return score(b.severity) - score(a.severity);
    return da - db;
  });
};

async function hashSha256(text) {
  if (!window.crypto?.subtle) return 'Unavailable';
  const encoded = new TextEncoder().encode(text);
  const digest = await window.crypto.subtle.digest('SHA-256', encoded);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

const mdSafe = (v) => String(v ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');

function toMarkdown(report) {
  const lines = [];
  lines.push('# Digital Forensic Log Investigation Report', '');
  lines.push('## 1. Cover Page');
  lines.push(`- **Case ID:** ${report.cover.caseId}`);
  lines.push(`- **Date:** ${report.cover.date}`);
  lines.push(`- **Prepared By:** ${report.cover.investigators}`);
  lines.push(`- **Credentials:** ${report.cover.credentials}`);
  lines.push(`- **Organization:** ${report.cover.organization}`);
  lines.push(`- **Jurisdiction:** ${report.cover.jurisdiction}`);
  lines.push(`- **Confidentiality:** ${report.cover.confidentiality}`, '');
  lines.push('## 2. Table of Contents');
  report.toc.forEach((t, i) => lines.push(`${i + 1}. ${t}`));
  lines.push('', '## 3. Executive Summary', report.executive, '', '## 4. Scope and Purpose');
  lines.push(`- Purpose: ${report.scope.purpose}`);
  lines.push(`- Legal Authority: ${report.scope.legalAuthority}`);
  lines.push(`- Timeframe: ${report.scope.timeframe}`);
  lines.push(`- Systems Reviewed: ${report.scope.systems}`, '', '## 5. Case Background and Incident Details');
  lines.push(`- Incident Window: ${report.background.window}`);
  lines.push(`- Alert Source: ${report.background.alertSource}`);
  lines.push(`- Description: ${report.background.description}`, '', '## 6. Evidence Collection');
  lines.push(`- Collection Window: ${report.evidence.collectionWindow}`);
  report.evidence.methods.forEach((m) => lines.push(`- ${m}`));
  lines.push('', '| Evidence | Rows | Time Range | SHA-256 |', '| --- | ---: | --- | --- |');
  if (!report.evidence.hashes.length) lines.push('| No evidence rows | 0 | N/A | N/A |');
  report.evidence.hashes.forEach((h) =>
    lines.push(`| ${mdSafe(h.evidence)} | ${h.rows} | ${mdSafe(h.timeRange)} | ${mdSafe(h.sha256)} |`)
  );
  lines.push('', '### Chain of Custody', '| Timestamp | Handler | Description | Hash | Reference |', '| --- | --- | --- | --- | --- |');
  if (!report.evidence.chain.length) lines.push('| No chain entries | N/A | N/A | N/A | N/A |');
  report.evidence.chain.forEach((c) =>
    lines.push(`| ${mdSafe(c.timestamp)} | ${mdSafe(c.user)} | ${mdSafe(c.description)} | ${mdSafe(c.hash)} | ${mdSafe(c.reference)} |`)
  );
  lines.push('', '## 7. Tools and Methodology');
  report.tools.forEach((t) => lines.push(`- ${t}`));
  report.methodology.forEach((m, i) => lines.push(`${i + 1}. ${m}`));
  lines.push('', '## 8. Analysis and Findings', '| Timestamp | Source | Event | Severity | Interpretation |', '| --- | --- | --- | --- | --- |');
  if (!report.findings.timeline.length) lines.push('| No notable timeline rows | N/A | N/A | N/A | N/A |');
  report.findings.timeline.slice(0, 35).forEach((e) =>
    lines.push(`| ${mdSafe(fmt(e.timestamp))} | ${mdSafe(e.source)} | ${mdSafe(e.event)} | ${mdSafe(e.severity.toUpperCase())} | ${mdSafe(e.interpretation)} |`)
  );
  report.findings.correlations.forEach((c) => lines.push(`- ${c}`));
  if (report.visuals?.riskGauge || report.visuals?.evidenceBars || report.visuals?.timelineSequence) {
    lines.push('', '## 8A. Visual Intelligence');
    if (report.visuals?.riskGauge) lines.push(`![Risk Gauge](${report.visuals.riskGauge})`);
    if (report.visuals?.evidenceBars) lines.push(`![Evidence Distribution](${report.visuals.evidenceBars})`);
    if (report.visuals?.timelineSequence) lines.push(`![Timeline Sequence](${report.visuals.timelineSequence})`);
  }
  lines.push('', '## 9. Conclusion', report.conclusion, '', '## 10. Recommendations');
  report.recommendations.forEach((r, i) => lines.push(`${i + 1}. ${r}`));
  lines.push('', '## 11. Appendices', '| Category | Rows |', '| --- | ---: |');
  report.appendices.summary.forEach((s) => lines.push(`| ${mdSafe(s.category)} | ${s.rows} |`));
  lines.push('- Supporting screenshots: attach operator screenshots from Live Sentinel session as required by court submission policy.');
  lines.push('- Supporting logs and evidence outputs are reflected in the hash and chain-of-custody sections.');
  lines.push('', '### Legal Admissibility Note', report.legalNote, '');
  return lines.join('\n');
}

export default function Page3AIForensicEngine() {
  const [form, setForm] = useState(DEFAULT_FORM);
  const [snapshot, setSnapshot] = useState(null);
  const [report, setReport] = useState(null);
  const [reportGeneratedAt, setReportGeneratedAt] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [copyNote, setCopyNote] = useState('');

  const setField = (e) => setForm((p) => ({ ...p, [e.target.name]: e.target.value }));

  const buildReport = async (data, values) => {
    const rows = {};
    EVIDENCE.forEach(({ key }) => {
      rows[key] = list(data?.historical?.data?.[key]);
    });

    const summary = EVIDENCE.map((e) => ({ category: e.label, rows: rows[e.key].length }));
    const totalRows = summary.reduce((sum, r) => sum + r.rows, 0);
    const window = allWindow(rows);
    const timeline = buildTimeline(rows, list(data?.timeline?.timeline)).slice(0, 120);
    const riskScore = Number(data?.risk?.risk_score || 0);
    const riskLevel = String(data?.risk?.severity || '').toUpperCase() || (riskScore >= 70 ? 'HIGH' : riskScore >= 40 ? 'MEDIUM' : 'LOW');

    const authFail = rows.auth.filter((r) => String(r.Status || '').toLowerCase() === 'failure').length;
    const procHigh = rows.processes.filter((r) => Number(r.anomalyScore ?? r.AnomalyScore ?? 0) >= 60).length;
    const netHigh = rows.network.filter((r) => Number(r.BeaconScore ?? r.beacon_score ?? 0) >= 45).length;
    const regHigh = rows.registry.filter((r) => Number(r.PersistenceRisk ?? r.persistence_risk ?? 0) >= 45).length;
    const criticalEvents = rows.events.filter((r) => ['critical', 'error'].includes(String(r.Level || '').toLowerCase())).length;

    const topIds = topCounts(rows.events, 'EventID', 5);
    const topSources = topCounts(rows.events, 'Source', 5);

    const hashes = [];
    for (let i = 0; i < EVIDENCE.length; i += 1) {
      const e = EVIDENCE[i];
      if (!rows[e.key].length) continue;
      hashes.push({
        evidence: e.label,
        rows: rows[e.key].length,
        timeRange: rangeText(rows[e.key]),
        sha256: await hashSha256(JSON.stringify(rows[e.key]))
      });
    }

    const chain = list(data?.chain?.chain_of_custody).map((c) => ({
      timestamp: fmt(c.timestamp),
      user: c.user || 'Unknown',
      description: c.description || 'No description',
      hash: c.hash || 'N/A',
      reference: c?.metadata?.file_name || c?.metadata?.case_id || 'N/A'
    }));

    const correlations = [];
    if (procHigh && regHigh) correlations.push('Suspicious process execution overlaps with persistence-related registry changes.');
    if (authFail && netHigh) correlations.push('Authentication failures correlate with anomalous network activity.');
    if (criticalEvents && timeline.filter((t) => t.severity === 'high').length) correlations.push('High-severity logs align with correlated timeline events.');
    if (!correlations.length) correlations.push('No strong multi-source attack chain is confirmed from the currently available artifacts.');

    const recommendations = [];
    if (authFail) recommendations.push('Strengthen authentication controls (MFA and lockout policy) for privileged and remote accounts.');
    if (netHigh) recommendations.push('Investigate and restrict suspicious outbound connections through egress filtering.');
    if (regHigh) recommendations.push('Audit and harden autorun and scheduled-task persistence paths.');
    if (procHigh) recommendations.push('Apply application control policies for script interpreters and living-off-the-land binaries.');
    recommendations.push(`Maintain hash verification and chain-of-custody records for all evidence handling in ${values.jurisdiction}.`);

    const systems = Array.from(new Set(rows.events.map((r) => r.Computer).filter(Boolean)));
    const incidentStart = timeline[0]?.timestamp || window.start || data?.dashboard?.last_scrape?.timestamp;
    const incidentEnd = timeline[timeline.length - 1]?.timestamp || window.end || data?.dashboard?.last_scrape?.timestamp;

    const reportObj = {
      cover: {
        caseId: values.caseId,
        date: dateOnly(new Date()),
        investigators: values.investigators,
        credentials: values.credentials,
        organization: values.organization,
        jurisdiction: values.jurisdiction,
        confidentiality: values.confidentiality
      },
      toc: [
        'Cover Page', 'Table of Contents', 'Executive Summary', 'Scope and Purpose', 'Case Background and Incident Details',
        'Evidence Collection', 'Tools and Methodology', 'Analysis and Findings', 'Conclusion', 'Recommendations', 'Appendices'
      ],
      executive:
        `Case ${values.caseId} was analyzed from latest Live Sentinel evidence. ` +
        `A total of ${totalRows} artifacts were reviewed with a Neural Engine risk level of ${riskLevel} (${riskScore.toFixed(1)}%). ` +
        `Key findings include ${criticalEvents} high-severity event records, ${procHigh} suspicious process indicators, ${regHigh} persistence-related registry indicators, and ${netHigh} anomalous network indicators.`,
      scope: {
        purpose: 'Document incident facts, correlate events, preserve evidence integrity, and support legal submission.',
        legalAuthority: values.legalAuthority,
        timeframe: window.text,
        systems: systems.length ? systems.join(', ') : 'Endpoint under investigation'
      },
      background: {
        window: `${fmt(incidentStart)} to ${fmt(incidentEnd)}`,
        alertSource: 'Live Sentinel scrape with Neural Engine correlation',
        description: 'Investigation triggered after live scraping; artifacts reviewed across logs, process, registry, network, auth, and system layers.'
      },
      evidence: {
        collectionWindow: window.text,
        methods: [
          'Collected live evidence via /api/scrape/start.',
          'Aggregated persisted evidence via /api/scrape/historical-data.',
          'Used /api/analysis/timeline and /api/analysis/risk-gauge for correlation context.',
          'Retrieved custody records via /api/export/chain-of-custody.'
        ],
        hashes,
        chain
      },
      tools: [
        `WinSentinel Backend API v${data?.health?.version || '1.x'}`,
        'Live Sentinel collectors (process, registry, network, event logs)',
        'Neural Engine risk and timeline services',
        'Chain-of-custody export ledger'
      ],
      methodology: [
        'Collect and aggregate forensic artifacts.',
        'Compute SHA-256 hashes for evidence-set integrity.',
        'Build timeline and correlate cross-source indicators.',
        'Document findings, objective conclusion, and recommendations.'
      ],
      findings: {
        timeline,
        correlations,
        notes: [
          `Top EventIDs: ${topIds.map((x) => `${x.name} (${x.count})`).join(', ') || 'N/A'}`,
          `Top Sources: ${topSources.map((x) => `${x.name} (${x.count})`).join(', ') || 'N/A'}`,
          `Risk Assessment: ${riskLevel} (${riskScore.toFixed(1)}%)`
        ]
      },
      conclusion:
        `Based on currently collected evidence, Case ${values.caseId} ${timeline.some((t) => t.severity === 'high') ? 'shows material indicators requiring response and legal review.' : 'shows limited high-severity indicators in the available window.'}`,
      recommendations,
      appendices: { summary },
      legalNote:
        `This report is clear, fact-based, and prepared for legal admissibility review in ${values.jurisdiction}. ` +
        'Hash values, timestamps, and available chain-of-custody references are included.'
    };

    reportObj.visuals = {
      riskGauge: makeRiskGaugeSvg(riskScore, riskLevel),
      evidenceBars: makeEvidenceBarsSvg(summary),
      timelineSequence: makeTimelineSequenceSvg(timeline)
    };

    reportObj.markdown = toMarkdown(reportObj);
    return reportObj;
  };

  const load = async (override = null) => {
    setLoading(true);
    setError('');
    try {
      const [healthRes, statsRes, histRes, timelineRes, riskRes, chainRes] = await Promise.allSettled([
        axios.get(`${API_BASE.replace('/api', '')}/health`),
        axios.get(`${API_BASE}/dashboard/stats`),
        axios.get(`${API_BASE}/scrape/historical-data`, {
          params: { lookback_days: 0, max_scrapes: 300, max_rows: 5000 }
        }),
        axios.get(`${API_BASE}/analysis/timeline`),
        axios.get(`${API_BASE}/analysis/risk-gauge`),
        axios.get(`${API_BASE}/export/chain-of-custody`)
      ]);

      const data = {
        health: healthRes.status === 'fulfilled' ? healthRes.value.data : {},
        dashboard: statsRes.status === 'fulfilled' ? statsRes.value.data : {},
        historical: histRes.status === 'fulfilled' ? histRes.value.data : {},
        timeline: timelineRes.status === 'fulfilled' ? timelineRes.value.data : {},
        risk: riskRes.status === 'fulfilled' ? riskRes.value.data : {},
        chain: chainRes.status === 'fulfilled' ? chainRes.value.data : {}
      };

      setSnapshot(data);
      const fallbackCase = data?.dashboard?.last_scrape?.case_id || makeCaseId();
      const merged = {
        ...form,
        ...(override || {}),
        caseId: (override?.caseId || form.caseId || fallbackCase).trim()
      };
      setForm((p) => ({ ...p, ...merged }));
      // Keep dashboard clean: do not auto-render court report content.
      // Report is generated only when user clicks "Generate Report".
      setReport(null);
      setReportGeneratedAt('');
    } catch (e) {
      setError(e.response?.data?.detail || e.message || 'Failed to load forensic evidence.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const regenerate = async () => {
    if (!snapshot) {
      await load(form);
      return;
    }
    setLoading(true);
    setError('');
    try {
      const merged = { ...form, caseId: form.caseId || makeCaseId() };
      setForm((p) => ({ ...p, caseId: merged.caseId }));
      const built = await buildReport(snapshot, merged);
      setReport(built);
      setReportGeneratedAt(new Date().toISOString());
    } catch (e) {
      setError(e.message || 'Failed to regenerate report.');
    } finally {
      setLoading(false);
    }
  };

  const copyReport = async () => {
    if (!report?.markdown) return;
    try {
      await navigator.clipboard.writeText(report.markdown);
      setCopyNote('Report copied to clipboard.');
    } catch {
      setCopyNote('Clipboard access failed.');
    }
    setTimeout(() => setCopyNote(''), 1800);
  };

  const downloadReport = () => {
    if (!report?.markdown) return;
    const file = `${(form.caseId || 'forensic_report').replace(/[^a-zA-Z0-9_-]/g, '_')}_court_report.md`;
    const blob = new Blob([report.markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = file;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="glass-card neon-card rounded-xl p-6 border border-cyan-500/25">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-2xl font-bold text-slate-800 flex items-center">
              <FileText className="h-6 w-6 mr-2 text-cyan-400" />
              Court-Ready Forensic Report
            </h2>
            <p className="text-slate-600 text-sm mt-1">
              Generate a structured Digital Forensic Log Investigation Report from latest Live Sentinel scraping.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => load(form)}
              disabled={loading}
              className="px-4 py-2 rounded-lg bg-slate-100 border border-slate-300 text-slate-700 hover:bg-slate-200 disabled:opacity-60 disabled:cursor-not-allowed flex items-center"
            >
              <RefreshCw className={`h-4 w-4 mr-2 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <button
              onClick={regenerate}
              disabled={loading}
              className="px-4 py-2 rounded-lg bg-cyan-600 text-white hover:bg-cyan-700 disabled:opacity-60 disabled:cursor-not-allowed"
            >
              Generate Report
            </button>
            <button
              onClick={copyReport}
              disabled={!report}
              className="px-4 py-2 rounded-lg bg-slate-100 border border-slate-300 text-slate-700 hover:bg-slate-200 disabled:opacity-60 disabled:cursor-not-allowed flex items-center"
            >
              <Copy className="h-4 w-4 mr-2" />
              Copy
            </button>
            <button
              onClick={downloadReport}
              disabled={!report}
              className="px-4 py-2 rounded-lg bg-green-600 text-white hover:bg-green-700 disabled:opacity-60 disabled:cursor-not-allowed flex items-center"
            >
              <Download className="h-4 w-4 mr-2" />
              Download
            </button>
          </div>
        </div>
        {copyNote && <p className="text-sm text-emerald-700 mt-2">{copyNote}</p>}
      </div>

      <div className="glass-card neon-card rounded-xl p-6 border border-cyan-500/25">
        <h3 className="text-lg font-semibold text-slate-800 mb-4">Report Metadata</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <input
            name="caseId"
            value={form.caseId}
            onChange={setField}
            placeholder="Case ID"
            className="bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800 placeholder:text-slate-500"
          />
          <input
            name="jurisdiction"
            value={form.jurisdiction}
            onChange={setField}
            placeholder="Jurisdiction"
            className="bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800 placeholder:text-slate-500"
          />
          <input
            name="investigators"
            value={form.investigators}
            onChange={setField}
            placeholder="Investigator(s)"
            className="bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800 placeholder:text-slate-500"
          />
          <input
            name="credentials"
            value={form.credentials}
            onChange={setField}
            placeholder="Credentials"
            className="bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800 placeholder:text-slate-500"
          />
          <input
            name="organization"
            value={form.organization}
            onChange={setField}
            placeholder="Organization"
            className="md:col-span-2 bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800 placeholder:text-slate-500"
          />
          <input
            name="legalAuthority"
            value={form.legalAuthority}
            onChange={setField}
            placeholder="Legal authority"
            className="md:col-span-2 bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800 placeholder:text-slate-500"
          />
          <textarea
            name="confidentiality"
            value={form.confidentiality}
            onChange={setField}
            rows={3}
            className="md:col-span-2 bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800 placeholder:text-slate-500"
          />
        </div>
      </div>

      {loading && (
        <div className="glass-card rounded-xl p-4 border border-cyan-500/25 text-cyan-700">
          Loading evidence and building report...
        </div>
      )}

      {error && (
        <div className="bg-red-50 border border-red-200 rounded-xl p-4 text-red-700 flex items-start">
          <AlertTriangle className="h-5 w-5 mr-2 mt-0.5" />
          {error}
        </div>
      )}

      {report && (
        <div className="space-y-3">
          <div className="glass-card rounded-xl p-5 border border-emerald-500/25">
            <h3 className="font-semibold text-emerald-700">Report Generated</h3>
            <p className="text-sm text-slate-700 mt-2">
              Court-ready report for case <span className="font-mono">{report.cover.caseId}</span> is ready.
            </p>
            <p className="text-xs text-slate-600 mt-2">
              Generated at: {reportGeneratedAt ? fmt(reportGeneratedAt) : 'just now'}
            </p>
            <p className="text-xs text-slate-600 mt-1">
              Use <strong>Copy</strong> or <strong>Download</strong> to view full report content.
            </p>
          </div>
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            <div className="glass-card rounded-xl p-4 border border-cyan-500/25">
              <h4 className="text-sm font-semibold text-cyan-700 mb-2">Risk Gauge Visual</h4>
              {report?.visuals?.riskGauge ? (
                <img src={report.visuals.riskGauge} alt="Risk Gauge" className="w-full rounded-lg border border-slate-200" />
              ) : (
                <p className="text-xs text-slate-500">No visual available.</p>
              )}
            </div>
            <div className="glass-card rounded-xl p-4 border border-cyan-500/25">
              <h4 className="text-sm font-semibold text-cyan-700 mb-2">Evidence Distribution</h4>
              {report?.visuals?.evidenceBars ? (
                <img src={report.visuals.evidenceBars} alt="Evidence Distribution" className="w-full rounded-lg border border-slate-200" />
              ) : (
                <p className="text-xs text-slate-500">No visual available.</p>
              )}
            </div>
            <div className="glass-card rounded-xl p-4 border border-cyan-500/25">
              <h4 className="text-sm font-semibold text-cyan-700 mb-2">Timeline Sequence</h4>
              {report?.visuals?.timelineSequence ? (
                <img src={report.visuals.timelineSequence} alt="Timeline Sequence" className="w-full rounded-lg border border-slate-200" />
              ) : (
                <p className="text-xs text-slate-500">No visual available.</p>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
