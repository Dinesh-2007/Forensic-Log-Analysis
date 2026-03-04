import React, { useState, useEffect, useMemo } from 'react';
import { Play, AlertTriangle, Lock, CheckCircle, BarChart3, PieChart, TrendingUp, Shield, Activity, Loader2, RefreshCw, Download } from 'lucide-react';
import axios from 'axios';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  BarElement,
  PointElement,
  LineElement,
  ArcElement,
  Title,
  Tooltip,
  Legend
} from 'chart.js';
import { Bar, Pie, Line, Doughnut } from 'react-chartjs-2';

ChartJS.register(
  CategoryScale,
  LinearScale,
  BarElement,
  PointElement,
  LineElement,
  ArcElement,
  Title,
  Tooltip,
  Legend
);

const API_BASE = 'http://localhost:5006/api';

export default function Page1LiveScraping() {
  const [scrapeConfig] = useState({
    scope: 'full_system',
    include_processes: true,
    include_registry: true,
    include_network: true,
    include_packet_capture: true,
    include_event_logs: true,
    include_historical_artifacts: true,
    include_forensic_images: false
  });

  const [scrapingInProgress, setScrapingInProgress] = useState(false);
  const [scrapedData, setScrapedData] = useState(null);
  const [systemTelemetry, setSystemTelemetry] = useState(null);
  const [telemetryHistory, setTelemetryHistory] = useState([]);
  const [backendStatus, setBackendStatus] = useState(null);
  const [backendReachable, setBackendReachable] = useState(false);
  const [privilegeStatus, setPrivilegeStatus] = useState(null);
  const [errorMessage, setErrorMessage] = useState(null);
  const [aiAnalyzing, setAiAnalyzing] = useState(false);
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [llmStatus, setLlmStatus] = useState(null);
  const metricConfig = [
    { id: 'processes', label: 'Processes', color: '#0ea5e9' },
    { id: 'network', label: 'Network', color: '#a855f7' },
    { id: 'registry', label: 'Registry', color: '#f59e0b' },
    { id: 'files', label: 'Files', color: '#22c55e' },
    { id: 'events', label: 'Events', color: '#10b981' },
    { id: 'system', label: 'System', color: '#14b8a6' },
    { id: 'auth_failures', label: 'Auth failures', color: '#ef4444' },
  ];
  const [aiMetricScope, setAiMetricScope] = useState('all'); // 'all' or single metric id
  const [aiMetricChartType, setAiMetricChartType] = useState('line'); // 'bar' | 'line'
  const mockAuthRows = [
    { User: 'LAB\\Analyst', LogonType: 'Interactive', Status: 'Success', Timestamp: new Date().toISOString() },
    { User: 'LAB\\Guest', LogonType: 'Remote', Status: 'Failure', Timestamp: new Date(Date.now() - 300000).toISOString() },
  ];
  const [aiDashboardOpen, setAiDashboardOpen] = useState(false);
  const [eventMetadataRows, setEventMetadataRows] = useState([]);
  const [rowsToShow, setRowsToShow] = useState(100);
  const [processRows, setProcessRows] = useState([]);
  const [fileRows, setFileRows] = useState([]);
  const [registryRows, setRegistryRows] = useState([]);
  const [networkRows, setNetworkRows] = useState([]);
  const [authRows, setAuthRows] = useState([]);
  const [systemRows, setSystemRows] = useState([]);
  const [scraperLogRows, setScraperLogRows] = useState([]);
  const [historyEntries, setHistoryEntries] = useState([]);
  const [moduleStatus, setModuleStatus] = useState(null);
  const [systemIntegrity, setSystemIntegrity] = useState(0);
  const [historicalMeta, setHistoricalMeta] = useState(null);
  const [activeDataView, setActiveDataView] = useState('events');
  const [dataLoading, setDataLoading] = useState(false);

  const chartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { labels: { color: '#94a3b8', font: { size: 11 } } },
      tooltip: { backgroundColor: 'rgba(15,23,42,0.95)', titleColor: '#e2e8f0', bodyColor: '#cbd5e1' }
    },
    scales: {
      x: {
        ticks: { color: '#94a3b8', maxRotation: 45 },
        grid: { color: 'rgba(56, 189, 248, 0.1)' }
      },
      y: {
        ticks: { color: '#94a3b8' },
        beginAtZero: true,
        grid: { color: 'rgba(56, 189, 248, 0.1)' }
      }
    }
  };

  const pieChartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { position: 'bottom', labels: { color: '#94a3b8', font: { size: 11 }, padding: 12 } },
      tooltip: { backgroundColor: 'rgba(15,23,42,0.95)', titleColor: '#e2e8f0', bodyColor: '#cbd5e1' }
    }
  };

  const computeSystemIntegrity = (sysRows, eventRows) => {
    if (sysRows && sysRows.length > 0) {
      const totalDelta = sysRows.reduce((sum, r) => sum + (r.IntegrityDelta || 0), 0);
      return Math.min(100, Math.max(0, Math.round(100 + totalDelta)));
    }
    if (eventRows && eventRows.length > 0) {
      const weights = { Critical: 8, Error: 5, Warning: 3, Information: 1 };
      const penalty = eventRows.reduce((sum, r) => sum + (weights[r.Level] || 1), 0);
      return Math.min(100, Math.max(0, Math.round(100 - penalty / 6)));
    }
    return 0;
  };

  const getIntegrityBadge = (score) => {
    if (score >= 85) return { label: 'Healthy', color: 'text-emerald-400', bg: 'bg-emerald-500/20 border-emerald-400/40' };
    if (score >= 70) return { label: 'Guarded', color: 'text-amber-400', bg: 'bg-amber-500/20 border-amber-400/40' };
    return { label: 'Critical', color: 'text-red-400', bg: 'bg-red-500/20 border-red-400/40' };
  };

  const mapSeverityToLevel = (sev) => {
    const s = (sev || '').toLowerCase();
    if (s === 'critical') return 'Critical';
    if (s === 'high') return 'Error';
    if (s === 'medium') return 'Warning';
    if (s === 'low' || s === 'information') return 'Information';
    return ['Critical', 'Error', 'Warning', 'Information'].includes(sev) ? sev : 'Information';
  };

  const parseTimestamp = (value) => {
    if (value === null || value === undefined || value === '') return null;
    const raw = typeof value === 'string' ? value.trim() : value;
    if (raw === '') return null;
    if (typeof raw === 'number' || (typeof raw === 'string' && /^\d+$/.test(raw))) {
      const num = typeof raw === 'number' ? raw : Number(raw);
      if (Number.isFinite(num)) {
        const ms = num < 1000000000000 ? num * 1000 : num;
        const dtNum = new Date(ms);
        if (!Number.isNaN(dtNum.getTime())) return dtNum;
      }
    }
    const dt = new Date(raw);
    if (Number.isNaN(dt.getTime())) return null;
    return dt;
  };

  const formatTimestamp = (value) => {
    const dt = parseTimestamp(value);
    if (!dt) return 'N/A';
    return dt.toLocaleString();
  };

  const toLocalDayBucket = (value) => {
    const dt = parseTimestamp(value);
    return dt ? dt.toLocaleDateString('en-CA') : null;
  };

  const toLocalMinuteBucket = (value) => {
    const dt = parseTimestamp(value);
    if (!dt) return null;
    return dt.toLocaleString('sv-SE', { hour12: false }).slice(0, 16);
  };

  const formatAge = (ageSeconds) => {
    if (!Number.isFinite(ageSeconds) || ageSeconds < 0) return 'unknown age';
    if (ageSeconds < 60) return `${ageSeconds}s ago`;
    const mins = Math.floor(ageSeconds / 60);
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    const remMins = mins % 60;
    return remMins > 0 ? `${hrs}h ${remMins}m ago` : `${hrs}h ago`;
  };

  const countProcessNodes = (nodes) => {
    if (!Array.isArray(nodes) || nodes.length === 0) return 0;
    return nodes.reduce((sum, node) => sum + 1 + countProcessNodes(node.children || []), 0);
  };

  const normalizeEventId = (value, fallback = '1000') => {
    const text = value == null ? '' : String(value).trim();
    if (!text) return fallback;
    const numeric = Number(text);
    if (Number.isFinite(numeric) && numeric > 0) return String(Math.trunc(numeric));
    if (/^(0|0\.0|none|null|nan|n\/a|na|-|unknown)$/i.test(text)) return fallback;
    return text;
  };

  const normalizeRunCount = (row) => {
    const candidate = row?.run_count ?? row?.RunCount ?? row?.execution_count ?? row?.ExecutionCount;
    const parsed = Number(candidate);
    if (Number.isFinite(parsed) && parsed >= 0) return Math.trunc(parsed);
    return 0;
  };

  const normalizeFlags = (value) => {
    if (Array.isArray(value)) return value.map((v) => String(v || '').trim()).filter(Boolean);
    const text = value == null ? '' : String(value).trim();
    if (!text) return [];
    const cleaned = text.startsWith('[') && text.endsWith(']') ? text.slice(1, -1) : text;
    return cleaned
      .split(/[|;,]/)
      .map((v) => String(v || '').trim().replace(/^['"]|['"]$/g, ''))
      .filter(Boolean);
  };

  const normalizeNetworkBytes = (row) => {
    const candidate = row?.BytesSent ?? row?.bytes_sent ?? row?.send_q ?? row?.SendQ;
    const parsed = Number(candidate);
    if (Number.isFinite(parsed) && parsed >= 0) return Math.trunc(parsed);
    return 0;
  };

  const deriveAuthFromEvents = (events) => {
    const out = [];
    (Array.isArray(events) ? events : []).forEach((evt) => {
      const source = String(evt?.Source || '').toLowerCase();
      const eventId = String(evt?.EventID || '').trim();
      const isAuthSource = /(ssh|sshd|sudo|pam|login|polkit|\bsu\b)/i.test(source);
      const isAuthEventId = eventId === '4624' || eventId === '4625' || eventId === '4672';
      if (!isAuthSource && !isAuthEventId) return;

      let status = 'Success';
      if (eventId === '4625' || ['Critical', 'Error', 'Warning'].includes(evt?.Level)) {
        status = 'Failure';
      }

      let logonType = 'Authentication';
      if (source.includes('ssh')) logonType = 'SSH';
      else if (source.includes('sudo')) logonType = 'sudo';
      else if (source.includes('pam')) logonType = 'PAM';
      else if (source.includes('polkit')) logonType = 'Polkit';
      else if (source.includes('su')) logonType = 'su';

      out.push({
        User: evt?.UserSID || 'unknown',
        LogonType: logonType,
        Status: status,
        Timestamp: evt?.Timestamp || evt?.TimeCreated || evt?.time_created || evt?.time || evt?.created_at || evt?.createdAt || evt?.ts || null,
        Source: evt?.Source || '',
        EventID: eventId || '1000',
      });
    });
    return out.filter((row) => row.Timestamp);
  };

  const mergeAuthRows = (rawAuthRows, events) => {
    const normalizedAuth = (Array.isArray(rawAuthRows) ? rawAuthRows : []).map((row) => ({
      User: row?.User || row?.user || row?.UserSID || row?.user_sid || 'unknown',
      LogonType: row?.LogonType || row?.logon_type || row?.Source || row?.source || 'Authentication',
      Status: row?.Status || row?.status || 'Unknown',
      Timestamp: row?.Timestamp || row?.timestamp || row?.TimeCreated || row?.time_created || row?.time || row?.created_at || row?.createdAt || row?.ts || null,
      Source: row?.Source || row?.source || '',
      EventID: normalizeEventId(row?.EventID ?? row?.event_id, '1000'),
    })).filter((row) => row.Timestamp || row.User || row.LogonType || row.Status !== 'Unknown');

    const derived = deriveAuthFromEvents(events);
    const merged = [...normalizedAuth, ...derived];
    const seen = new Set();
    const unique = [];
    merged.forEach((row) => {
      const key = [
        row.User,
        row.LogonType,
        row.Status,
        row.Timestamp,
        row.Source,
        row.EventID,
      ].join('|');
      if (seen.has(key)) return;
      seen.add(key);
      unique.push(row);
    });
    return unique;
  };

  const getEventIDBar = (rows) => {
    const counts = {};
    let nonNumericCount = 0;
    (rows || []).forEach((r) => {
      const raw = r?.EventID;
      const text = raw == null ? '' : String(raw).trim();
      if (!text) return;
      if (/^-?\d+$/.test(text)) {
        counts[text] = (counts[text] || 0) + 1;
      } else {
        nonNumericCount += 1;
      }
    });
    const entries = Object.entries(counts)
      .sort((a, b) => (b[1] - a[1]) || (Number(a[0]) - Number(b[0])))
      .slice(0, 15);
    const labels = entries.map(([eventId]) => eventId);
    const data = entries.map(([, count]) => count);
    if (nonNumericCount > 0 && labels.length < 15) {
      labels.push('Other');
      data.push(nonNumericCount);
    }
    if (labels.length === 0) return { labels: ['No data'], datasets: [{ label: 'Count', data: [0], backgroundColor: ['#e2e8f0'] }] };
    const colors = labels.map((_, i) => `hsl(${200 + (i / labels.length) * 100}, 70%, 50%)`);
    return { labels, datasets: [{ label: 'Count', data, backgroundColor: colors }] };
  };

  const getSourcePie = (rows) => {
    const counts = {};
    (rows || []).forEach(r => { counts[r.Source] = (counts[r.Source] || 0) + 1; });
    const labels = Object.keys(counts);
    const data = labels.map(l => counts[l]);
    if (labels.length === 0) return { labels: ['No scraped data'], datasets: [{ data: [0], backgroundColor: ['#94a3b8'] }] };
    const palette = ['#0ea5e9', '#8b5cf6', '#f97316', '#ef4444', '#22c55e', '#ec4899'];
    return { labels, datasets: [{ data, backgroundColor: labels.map((_, i) => palette[i % palette.length]) }] };
  };

  const getSeverityBar = (rows) => {
    const order = ['Critical', 'Error', 'Warning', 'Information'];
    const counts = { Critical: 0, Error: 0, Warning: 0, Information: 0 };
    (rows || []).forEach(r => { const k = order.includes(r.Level) ? r.Level : 'Information'; counts[k] += 1; });
    return { labels: order, datasets: [{ label: 'Count', data: order.map(k => counts[k]), backgroundColor: ['#ef4444', '#f87171', '#f59e0b', '#22c55e'] }] };
  };

  const getTimelineLine = (rows) => {
    const buckets = {};
    (rows || []).forEach(r => {
      const d = toLocalDayBucket(r.Timestamp);
      if (!d) return;
      buckets[d] = (buckets[d] || 0) + 1;
    });
    const labels = Object.keys(buckets).sort();
    const data = labels.map(l => buckets[l]);
    if (labels.length === 0) return { labels: ['No data'], datasets: [{ label: 'Events', data: [0], borderColor: '#0ea5e9', backgroundColor: '#0ea5e920', fill: true, tension: 0.3 }] };
    return { labels, datasets: [{ label: 'Events', data, borderColor: '#0ea5e9', backgroundColor: '#0ea5e940', fill: true, tension: 0.3 }] };
  };

  const getFileTimeline = (rows) => {
    const buckets = {};
    (rows || []).forEach(r => {
      const d = toLocalDayBucket(r.Timestamp);
      if (!d) return;
      buckets[d] = (buckets[d] || 0) + 1;
    });
    const labels = Object.keys(buckets).sort();
    const data = labels.map(l => buckets[l]);
    if (labels.length === 0) return { labels: ['No data'], datasets: [{ label: 'File events', data: [0], borderColor: '#22c55e', backgroundColor: '#22c55e20', fill: true, tension: 0.3 }] };
    return { labels, datasets: [{ label: 'File events', data, borderColor: '#22c55e', backgroundColor: '#22c55e40', fill: true, tension: 0.3 }] };
  };

  const getAuthTimeline = (rows) => {
    const buckets = {};
    (rows || []).forEach(r => {
      const d = toLocalMinuteBucket(r.Timestamp);
      if (!d) return;
      buckets[d] = (buckets[d] || 0) + 1;
    });
    const labels = Object.keys(buckets).sort();
    const data = labels.map(l => buckets[l]);
    if (labels.length === 0) return { labels: ['No data'], datasets: [{ label: 'Login events', data: [0], borderColor: '#8b5cf6', backgroundColor: '#8b5cf620', fill: true, tension: 0.3 }] };
    return { labels, datasets: [{ label: 'Login events', data, borderColor: '#8b5cf6', backgroundColor: '#8b5cf640', fill: true, tension: 0.3 }] };
  };

  const getSystemChangeTimeline = (rows) => {
    const buckets = {};
    (rows || []).forEach(r => {
      const d = toLocalMinuteBucket(r.Timestamp);
      if (!d) return;
      buckets[d] = (buckets[d] || 0) + 1;
    });
    const labels = Object.keys(buckets).sort();
    const data = labels.map(l => buckets[l]);
    if (labels.length === 0) return { labels: ['No data'], datasets: [{ label: 'Security changes', data: [0], borderColor: '#22c55e', backgroundColor: '#22c55e20', fill: true, tension: 0.3 }] };
    return { labels, datasets: [{ label: 'Security changes', data, borderColor: '#22c55e', backgroundColor: '#22c55e40', fill: true, tension: 0.3 }] };
  };

  const getTimelineData = () => getTimelineLine(eventMetadataRows);

  const getEventIDBarData = () => getEventIDBar(eventMetadataRows);

  const getSourcePieData = () => getSourcePie(eventMetadataRows);

  const getSeverityData = () => getSeverityBar(eventMetadataRows);

  const getNetworkData = () => {
    if (!networkRows || networkRows.length === 0) {
      return { labels: ['No scraped data'], datasets: [{ data: [0], backgroundColor: ['#94a3b8'] }] };
    }
    const counts = {};
    networkRows.forEach((row) => {
      const key = row.Protocol || 'Unknown';
      counts[key] = (counts[key] || 0) + 1;
    });
    const labels = Object.keys(counts);
    const data = labels.map((label) => counts[label]);
    const palette = ['#22d3ee', '#f97316', '#a855f7', '#34d399', '#f43f5e'];
    const colors = labels.map((_, i) => palette[i % palette.length]);
    return { labels, datasets: [{ data, backgroundColor: colors }] };
  };

  const getAuthTimelineData = () => getAuthTimeline(authRows);
  const getFileTimelineData = () => getFileTimeline(fileRows);
  const getSystemChangeData = () => getSystemChangeTimeline(systemRows);

  const computeMetrics = (datasets = {}) => {
    const {
      eventMetadataRows = [],
      processRows = [],
      networkRows = [],
      registryRows = [],
      fileRows = [],
      systemRows = [],
      authRows = [],
    } = datasets;
    const authFailures = authRows.filter(
      (a) => String(a.Status || a.status || '').toLowerCase() === 'failure'
    ).length;
    return {
      processes: processRows.length,
      network: networkRows.length,
      registry: registryRows.length,
      files: fileRows.length,
      events: eventMetadataRows.length,
      system: systemRows.length,
      auth_failures: authFailures
    };
  };

  const computePreventionSnapshot = (datasets = {}) => {
    const {
      processRows = [],
      networkRows = [],
      registryRows = [],
    } = datasets;

    const suspiciousProcesses = new Set([
      'mimikatz.exe', 'procdump.exe', 'psexec.exe', 'powershell.exe', 'cmd.exe',
      'wscript.exe', 'cscript.exe', 'rundll32.exe', 'mshta.exe', 'python.exe'
    ]);
    const suspiciousArgs = ['-enc', 'encodedcommand', 'base64', 'downloadstring', 'invoke-webrequest', 'mimikatz', 'logonpasswords', 'sekurlsa', 'dump'];
    const blockedPorts = new Set([4444, 5555, 6666, 31337, 12345]);
    const suspiciousPaths = ['\\appdata\\', '\\temp\\', '\\users\\public\\', '\\windows\\temp\\'];

    const terminatedProcesses = processRows.filter((p) => {
      const name = String(p.process || p.name || '').toLowerCase();
      const cmd = String(p.command_line || p.cmdline || '').toLowerCase();
      if (!name) return false;
      const suspiciousName = suspiciousProcesses.has(name);
      const hasBadArg = suspiciousArgs.some((arg) => cmd.includes(arg));
      const encoded = (cmd.includes('-enc') || cmd.includes('encodedcommand')) && cmd.includes('base64');
      return (suspiciousName && hasBadArg) || encoded;
    }).length;

    const blockedConnections = networkRows.filter((n) => {
      const remotePort = Number(n.remote_port || n.dest_port || n.port || 0);
      const proc = String(n.process_name || n.process || '').toLowerCase();
      const external = (() => {
        const ip = String(n.remote_ip || n.remote_addr || '');
        return ip && !/^10\.|^172\.(1[6-9]|2[0-9]|3[0-1])\.|^192\.168\.|^127\.|^::1/.test(ip);
      })();
      return (blockedPorts.has(remotePort) && ['powershell.exe', 'cmd.exe', 'python.exe', 'wscript.exe'].includes(proc))
        || (external && ['powershell.exe', 'cmd.exe', 'python.exe'].includes(proc) && ![80, 443, 53].includes(remotePort));
    }).length;

    const quarantinedKeys = (() => {
      const runKeys = registryRows.filter((r) => /\\run/i.test(String(r.registry_path || r.path || '')));
      return runKeys.filter((r) => {
        const val = String(r.value_data || r.value || '').toLowerCase();
        return suspiciousPaths.some((p) => val.includes(p));
      }).length;
    })();

    const totalActions = terminatedProcesses + blockedConnections + quarantinedKeys;

    return {
      totalActions,
      terminatedProcesses,
      blockedConnections,
      quarantinedKeys,
      status: totalActions > 0 ? 'active_blocks' : 'benign'
    };
  };

  const getAiMetricsChartData = (systemMetrics, selection, chartType = 'line') => {
    const sys = systemMetrics || {};
    const selected = (selection && selection.length ? selection : metricConfig.map((x) => x.id));
    const labels = selected.map((id) => metricConfig.find((m) => m.id === id)?.label || id);
    const sysValues = selected.map((id) => sys[id] || 0);

    const { riskScore } = computeAiDetectionMetrics();
    const riskLine = labels.map(() => riskScore);

    const maxSys = sysValues.length ? Math.max(...sysValues) : 0;
    // Calculate suggestedMax to ensure blue line always appears below red line
    // Red line is at riskScore (0-100), representing its percentage of y1 axis height
    // To ensure blue line appears lower, scale it so its max is at ~80% of red line's position
    const riskPositionPercent = riskScore / 100; // Position of red line as percentage (0-1)
    const targetBluePercent = riskPositionPercent * 0.65; // Blue should be at 65% of red's height
    const suggestedMax = targetBluePercent > 0 
      ? Math.max(2000, Math.ceil(maxSys / targetBluePercent))
      : Math.max(2000, Math.ceil(maxSys * 1.2));

    return {
      labels,
      datasets: [
        {
          label: 'System (Count)',
          data: sysValues,
          type: chartType === 'bar' ? 'bar' : 'line',
          backgroundColor: chartType === 'bar' ? 'rgba(37,99,235,0.4)' : 'rgba(37,99,235,0.1)',
          borderColor: '#2563eb',
          borderWidth: 3,
          fill: chartType === 'bar',
          tension: 0.35,
          pointRadius: 5,
          pointHoverRadius: 7,
          pointBackgroundColor: '#2563eb',
          pointBorderColor: '#fff',
          pointBorderWidth: 2,
          showLine: true,
          yAxisID: 'y'
        },
        {
          label: 'AI Risk Score',
          data: riskLine,
          type: 'line',
          backgroundColor: 'rgba(239,68,68,0.1)',
          borderColor: '#ef4444',
          borderWidth: 3,
          fill: false,
          tension: 0.35,
          pointRadius: 5,
          pointHoverRadius: 7,
          pointBackgroundColor: '#ef4444',
          pointBorderColor: '#fff',
          pointBorderWidth: 2,
          showLine: true,
          yAxisID: 'y1'
        }
      ],
      meta: { suggestedMax }
    };
  };

  const aiMetricsChartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: true, position: 'top', labels: { color: '#64748b', font: { size: 11 } } } },
    scales: {
      y: {
        type: 'linear',
        position: 'left',
        beginAtZero: true,
        ticks: { precision: 0, color: '#475569' },
        title: { display: true, text: 'Event Volume (Count) — Events / Entries / Observations', color: '#475569', font: { size: 11 } }
      },
      y1: {
        type: 'linear',
        position: 'right',
        beginAtZero: true,
        min: 0,
        max: 100,
        ticks: { precision: 0, color: '#475569' },
        grid: { drawOnChartArea: false },
        title: { display: true, text: 'AI Risk Score (0-100)', color: '#475569', font: { size: 11 } }
      },
      x: { grid: { display: false }, ticks: { color: '#475569' } }
    }
  };

  const computeAiDetectionMetrics = () => {
    const riskScoreRaw = Number(aiAnalysis?.risk_score ?? aiAnalysis?.risk ?? 0);
    const riskScore = Number.isFinite(riskScoreRaw) ? Math.max(0, riskScoreRaw) : 0;
    return { riskScore };
  };

  const dynamicAiMetricsChartOptions = (labels = [], suggestedMax) => {
    const singleLabel = labels.length === 1 ? labels[0] : null;
    const yTitle = singleLabel
      ? `${singleLabel} count`
      : 'Event Volume (Count) - Events / Entries / Observations';
    const y1Title = singleLabel
      ? `${singleLabel} risk score (0-100)`
      : 'AI Risk Score (0-100)';

    return {
      responsive: true,
      maintainAspectRatio: false,
      plugins: aiMetricsChartOptions.plugins,
      scales: {
        y: {
          ...aiMetricsChartOptions.scales.y,
          suggestedMax: suggestedMax || undefined,
          title: { ...aiMetricsChartOptions.scales.y.title, text: yTitle }
        },
        y1: {
          ...aiMetricsChartOptions.scales.y1,
          title: { ...aiMetricsChartOptions.scales.y1.title, text: y1Title }
        },
        x: {
          ...aiMetricsChartOptions.scales.x,
          title: { display: !!singleLabel, text: singleLabel || 'Signals', color: '#475569', font: { size: 11 } }
        }
      }
    };
  };


  // --- Local AI pattern matcher (offline / fallback) ---
  const localMatchers = [
    {
      id: 'ransom_locked_ext',
      severity: 'CRITICAL',
      score: 35,
      test: ({ fileRows }) =>
        (fileRows || []).some((f) => /\.lock(ed)?$/i.test(f.file_path || '')),
      finding: 'Possible ransomware: files renamed with .lock/.locked',
      recommendation: 'Isolate host, stop encryption process, verify backups.'
    },
    {
      id: 'mass_failed_logons',
      severity: 'HIGH',
      score: 20,
      test: ({ eventMetadataRows }) =>
        (eventMetadataRows || []).filter((e) => String(e.EventID) === '4625').length >= 50,
      finding: 'High volume of failed logons (4625) suggests brute force.',
      recommendation: 'Enable lockout/MFA and block offending sources.'
    },
    {
      id: 'powershell_encoded',
      severity: 'HIGH',
      score: 18,
      test: ({ processRows }) =>
        (processRows || []).some((p) =>
          /powershell\.exe/i.test(p.process || '') &&
          /-enc\s+[A-Za-z0-9+/=]{20,}/i.test(p.command_line || '')
        ),
      finding: 'Encoded PowerShell execution detected (T1059.001).',
      recommendation: 'Capture memory, review parent chain, block script execution.'
    },
    {
      id: 'registry_persistence',
      severity: 'MEDIUM',
      score: 12,
      test: ({ registryRows }) =>
        (registryRows || []).some((r) =>
          /\\Run(Once)?$/i.test(r.registry_path || '') &&
          /(appdata|public|programdata|temp)/i.test(r.value_data || '')
        ),
      finding: 'Suspicious autorun registry entry (persistence).',
      recommendation: 'Delete autorun value and quarantine referenced binary.'
    },
    {
      id: 'dns_tunnel',
      severity: 'HIGH',
      score: 16,
      test: ({ networkRows }) =>
        (networkRows || []).some((n) =>
          /txt/i.test(n.QueryType || n.query_type || '') &&
          (n.query_count || 0) > 500 &&
          /[A-Za-z0-9+/]{30,}\./.test(n.query || '')
        ),
      finding: 'Possible DNS tunneling / data exfiltration.',
      recommendation: 'Block destination domain, capture PCAP, quarantine source host.'
    },
    {
      id: 'usb_bulk_copy',
      severity: 'MEDIUM',
      score: 10,
      test: ({ systemRows }) =>
        (systemRows || []).some((s) => /USB/i.test(s.Type || '') && (s.files_copied || 0) > 100),
      finding: 'Large data copy to USB mass storage detected.',
      recommendation: 'Review copied files and temporarily disable USB for the user.'
    }
  ];

  const runLocalAnalytics = (datasets) => {
    const hits = localMatchers.filter((matcher) => {
      try {
        return matcher.test(datasets);
      } catch {
        return false;
      }
    });

    if (hits.length === 0) {
      return {
        risk_score: 5,
        risk: 'LOW',
        findings: ['No high-confidence threats detected by pattern matcher.'],
        recommendations: ['Continue monitoring; run full scan if suspicious behavior returns.'],
        summary: 'No offline patterns triggered'
      };
    }

    const total = Math.min(100, hits.reduce((sum, h) => sum + h.score, 0));
    return {
      risk_score: total,
      risk: total >= 70 ? 'CRITICAL' : total >= 40 ? 'HIGH' : 'MEDIUM',
      findings: hits.map((h) => h.finding),
      recommendations: Array.from(new Set(hits.map((h) => h.recommendation))),
      summary: hits.map((h) => h.finding).join(' '),
      source: 'local_pattern_matcher'
    };
  };

  const isPublicIp = (ip) => {
    if (!ip || typeof ip !== 'string') return false;
    const priv = [/^10\./, /^192\.168\./, /^172\.(1[6-9]|2[0-9]|3[0-1])\./, /^127\./, /^169\.254\./];
    return !priv.some((r) => r.test(ip));
  };

  const buildOfflineAnalytics = (datasets) => {
    const {
      eventMetadataRows = [],
      processRows = [],
      networkRows = [],
      registryRows = [],
      fileRows = [],
      systemRows = [],
      authRows = []
    } = datasets || {};

    const pattern = runLocalAnalytics(datasets);

    const findings = [];
    const recommendations = new Set(pattern.recommendations || []);

    // Suspicious processes
    processRows.forEach((p) => {
      const flags = (p.forensic_flags || p.context_flags || []).map(String);
      const path = String(p.process || '');
      const cmd = String(p.command_line || '');
      const nonStdPath = /Users\\[^\\]+\\AppData/i.test(path) && !/\\Windows\\System32/i.test(path);
      const encodedPwsh = /powershell\.exe/i.test(path) && /-enc\s+[A-Za-z0-9+/=]{20,}/i.test(cmd);
      if (flags.length || nonStdPath || encodedPwsh) {
        findings.push({
          type: 'suspicious_process',
          severity: flags.some((f) => /MALWARE|SIGNATURE/i.test(f)) ? 'HIGH' : 'MEDIUM',
          details: `${path} ${flags.join(',') || (encodedPwsh ? 'ENCODED_CMD' : 'NON_STANDARD_PATH')}`,
          evidence_ref: p.pid ?? p.PID ?? null
        });
        recommendations.add('Capture memory and inspect parent/child process chain.');
      }
    });

    // Registry persistence
    registryRows.forEach((r) => {
      const path = String(r.registry_path || '');
      const val = String(r.value_data || '');
      if (/\\Run(Once)?$/i.test(path) && /(appdata|public|programdata|temp|\\Users\\Public)/i.test(val)) {
        findings.push({
          type: 'registry_persistence',
          severity: 'MEDIUM',
          details: `${path} -> ${val}`,
          evidence_ref: r.ValueName || r.value_name || null
        });
        recommendations.add('Delete suspicious autorun value and quarantine referenced binary.');
      }
    });

    // Network anomalies
    networkRows.forEach((n) => {
      const dst = n.RemoteIP || n.remote_ip || n.dst_ip || '';
      const bytes = Number(n.BytesSent ?? n.bytes_sent ?? 0);
      if (isPublicIp(dst) && bytes > 500000) {
        findings.push({
          type: 'network_exfil',
          severity: 'HIGH',
          details: `Large outbound transfer (${Math.round(bytes / 1024)} KB) to public IP ${dst}`,
          evidence_ref: dst
        });
        recommendations.add('Capture PCAP and block destination if unapproved.');
      }
    });

    // Auth failures
    const authFailures = authRows.filter((a) => String(a.Status || a.status || '').toLowerCase() === 'failure').length;
    if (authFailures >= 20) {
      findings.push({
        type: 'auth_bruteforce',
        severity: 'HIGH',
        details: `Detected ${authFailures} authentication failures`,
        evidence_ref: null
      });
      recommendations.add('Enable account lockout/MFA and block offending sources.');
    }

    // Event errors
    const eventErrors = eventMetadataRows.filter((e) => /error|critical/i.test(String(e.Level || ''))).length;
    if (eventErrors > 0) {
      findings.push({
        type: 'event_errors',
        severity: eventErrors > 10 ? 'HIGH' : 'MEDIUM',
        details: `${eventErrors} error/critical events observed`,
        evidence_ref: null
      });
    }

    // Compose summary
    const counts = computeMetrics(datasets);
    const authFailureCount = counts.auth_failures || 0;
    const summary = `Observed ${counts.processes} processes, ${counts.network} connections, ${counts.registry} registry entries, ${counts.events} events. Findings: ${findings.length} (patterns ${pattern.findings.length}).`;

    // Risk score blending
    const heuristicScore = Math.min(40, findings.length * 4 + (authFailureCount >= 20 ? 10 : 0));
    const riskScore = Math.min(100, Math.max(pattern.risk_score, pattern.risk_score + heuristicScore));
    const risk = riskScore >= 70 ? 'CRITICAL' : riskScore >= 40 ? 'HIGH' : 'MEDIUM';

    const combinedFindings = [
      ...findings,
      ...pattern.findings.map((f) => (typeof f === 'string'
        ? { type: 'pattern', severity: 'MEDIUM', details: f, evidence_ref: null, origin: 'system' }
        : { ...f, origin: f.origin || 'system' }))
    ];

    return {
      risk_score: riskScore,
      risk,
      findings: combinedFindings,
      summary,
      recommendations: Array.from(recommendations),
      source: 'offline_patterns_heuristics',
      metrics: counts
    };
  };

  const getTelemetrySeries = () => {
    const rows = telemetryHistory.slice(-60);
    return {
      labels: rows.map((r) => formatTimestamp(r.timestamp)),
      datasets: [
        {
          label: 'CPU %',
          data: rows.map((r) => r.cpu_percent),
          borderColor: '#0ea5e9',
          backgroundColor: 'rgba(14,165,233,0.15)',
          tension: 0.25,
          fill: true,
          pointRadius: 1
        },
        {
          label: 'Memory %',
          data: rows.map((r) => r.memory_percent),
          borderColor: '#22c55e',
          backgroundColor: 'rgba(34,197,94,0.12)',
          tension: 0.25,
          fill: true,
          pointRadius: 1
        }
      ]
    };
  };

  const syncHistoricalMetaWithScrape = (scrape) => {
    const ts = scrape?.timestamp;
    if (!ts) return;
    const tsParsed = parseTimestamp(ts);
    if (!tsParsed) return;
    setHistoricalMeta((prev) => {
      const prevTs = prev?.selectedTimestamp ? parseTimestamp(prev.selectedTimestamp) : null;
      if (prevTs && prevTs.getTime() >= tsParsed.getTime()) return prev || {
        selectedCaseId: scrape?.case_id || null,
        requestedCaseId: scrape?.case_id || null,
        selectedTimestamp: ts,
        dataAgeSeconds: 0,
        isFreshScan: true,
        scrapeCount: prev?.scrapeCount || 1
      };
      return {
        selectedCaseId: scrape?.case_id || prev?.selectedCaseId || null,
        requestedCaseId: scrape?.case_id || prev?.requestedCaseId || null,
        selectedTimestamp: ts,
        dataAgeSeconds: 0,
        isFreshScan: true,
        scrapeCount: prev?.scrapeCount || 1
      };
    });
  };

  const applyHistoricalData = (payload) => {
    const data = payload?.data || {};
    setModuleStatus(payload?.module_status || null);
    setHistoricalMeta({
      selectedCaseId: payload?.selected_case_id || null,
      requestedCaseId: payload?.requested_case_id || null,
      selectedTimestamp: payload?.selected_scrape_timestamp || null,
      dataAgeSeconds: Number.isFinite(Number(payload?.data_age_seconds)) ? Number(payload?.data_age_seconds) : null,
      isFreshScan: Boolean(payload?.is_fresh_scan),
      scrapeCount: Number(payload?.scrape_count || 0)
    });

    const events = (Array.isArray(data.events) ? data.events : []).map((e) => ({
      EventID: normalizeEventId(e?.EventID != null ? e.EventID : e?.event_id, '1000'),
      Timestamp: e.Timestamp || e.timestamp,
      Source: e.Source || e.source || '',
      Level: mapSeverityToLevel(e.Level || e.level || e.forensic_significance?.severity),
      Computer: e.Computer || e.computer || '',
      UserSID: e.UserSID || e.user_sid || ''
    })).filter((e) => e.Timestamp);

    const processes = Array.isArray(data.processes) ? data.processes : [];
    const network = (Array.isArray(data.network) ? data.network : []).map((row) => ({
      ...row,
      LocalIP: row?.LocalIP || row?.local_ip || row?.local_addr || '',
      RemoteIP: row?.RemoteIP || row?.remote_ip || row?.remote_addr || '',
      LocalPort: row?.LocalPort ?? row?.local_port ?? null,
      RemotePort: row?.RemotePort ?? row?.remote_port ?? null,
      Protocol: row?.Protocol || row?.protocol || '',
      State: row?.State || row?.state || '',
      BytesSent: normalizeNetworkBytes(row),
      forensic_flags: normalizeFlags(row?.forensic_flags),
      context_flags: normalizeFlags(row?.context_flags),
    }));
    const registry = Array.isArray(data.registry) ? data.registry : [];
    const files = (Array.isArray(data.files) ? data.files : []).map((row) => ({
      ...row,
      run_count: normalizeRunCount(row),
    }));
    const auth = mergeAuthRows(data.auth, events);
    const system = Array.isArray(data.system) ? data.system : [];

    setEventMetadataRows(events);
    setProcessRows(processes);
    setNetworkRows(network);
    setRegistryRows(registry);
    setFileRows(files);
    setAuthRows(auth);
    setSystemRows(system);
    return events.length > 0 || processes.length > 0 || network.length > 0 || registry.length > 0 || files.length > 0 || auth.length > 0 || system.length > 0;
  };

  const loadHistoricalData = async (caseId = null) => {
    try {
      const response = await axios.get(`${API_BASE}/scrape/historical-data`, {
        params: {
          latest_only: true,
          lookback_days: 0,
          max_scrapes: 1,
          max_rows: 5000,
          include_vector: false,
          case_id: caseId || undefined
        }
      });
      return applyHistoricalData(response.data);
    } catch (error) {
      console.error('Historical data fetch failed:', error);
      return false;
    }
  };

  const loadScraperLogs = async (caseId = null, hostKey = null) => {
    try {
      const params = { limit: 500 };
      if (caseId) params.case_id = caseId;
      if (hostKey) params.host_key = hostKey;
      const response = await axios.get(`${API_BASE}/scrape/logs`, { params });
      const rows = Array.isArray(response?.data?.logs) ? response.data.logs : [];
      if (rows.length > 0 || (!caseId && !hostKey)) {
        setScraperLogRows(rows);
        return rows.length > 0;
      }
      // Fallback: if the filtered query returned nothing, ask for the latest logs
      const fallbackResponse = await axios.get(`${API_BASE}/scrape/logs`, { params: { limit: 500 } });
      const fallbackRows = Array.isArray(fallbackResponse?.data?.logs) ? fallbackResponse.data.logs : [];
      setScraperLogRows(fallbackRows);
      return fallbackRows.length > 0;
    } catch (error) {
      console.error('Scraper log fetch failed:', error);
      setScraperLogRows([]);
      return false;
    }
  };

  const loadScrapeHistorySummaries = async (limit = 120) => {
    try {
      const response = await axios.get(`${API_BASE}/scrape/history`, {
        params: { limit, lookback_days: 0 }
      });
      const entries = Array.isArray(response?.data?.entries) ? response.data.entries : [];
      setHistoryEntries(entries);
      return entries;
    } catch (error) {
      console.error('Scrape history fetch failed:', error);
      setHistoryEntries([]);
      return [];
    }
  };

  const loadPersistedSession = async () => {
    let hasAnyData = false;
    try {
      const latestResponse = await axios.get(`${API_BASE}/scrape/latest`);
      const latestPayload = latestResponse?.data || {};
      const latestScrape = latestPayload?.exists ? latestPayload?.scrape : null;
      if (latestScrape && typeof latestScrape === 'object') {
        setScrapedData(latestScrape);
        const selectedCaseId = latestPayload?.summary?.case_id || latestScrape?.case_id || null;
        const selectedHostKey = latestPayload?.summary?.host_key || latestScrape?.host_key || null;
        const hasHistorical = await loadHistoricalData(selectedCaseId);
        const hasLogs = await loadScraperLogs(selectedCaseId, selectedHostKey);
        hasAnyData = hasHistorical || hasLogs;
      } else {
        setScrapedData(null);
        const hasHistorical = await loadHistoricalData();
        const hasLogs = await loadScraperLogs();
        hasAnyData = hasHistorical || hasLogs;
      }
    } catch (error) {
      console.error('Persisted session load failed:', error);
      setScrapedData(null);
      const hasHistorical = await loadHistoricalData();
      const hasLogs = await loadScraperLogs();
      hasAnyData = hasHistorical || hasLogs;
    }
    await loadScrapeHistorySummaries();
    return hasAnyData;
  };

  const clearLiveData = () => {
    setEventMetadataRows([]);
    setProcessRows([]);
    setRegistryRows([]);
    setFileRows([]);
    setNetworkRows([]);
    setAuthRows([]);
    setSystemRows([]);
    setScraperLogRows([]);
    setModuleStatus(null);
    setScrapedData(null);
    setHistoricalMeta(null);
  };

  const handleReloadSavedData = async () => {
    setDataLoading(true);
    setErrorMessage(null);
    try {
      const hydrated = await loadPersistedSession();
      if (!hydrated) {
        clearLiveData();
      }
    } finally {
      setDataLoading(false);
    }
  };

  // Initialize on mount: no auto-scan/no auto-hydration.
  useEffect(() => {
    let cancelled = false;
    const boot = async () => {
      setDataLoading(true);
      await checkBackendStatus();
      await checkPrivilegeStatus();
      if (!cancelled) clearLiveData();
      if (!cancelled) setDataLoading(false);
    };
    boot();
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    let cancelled = false;
    let timer = null;
    const pollTelemetry = async () => {
      try {
        const resp = await axios.get(`${API_BASE}/scrape/system-telemetry`);
        const payload = resp?.data || null;
        if (!payload || cancelled) return;
        setSystemTelemetry(payload);
        setTelemetryHistory((prev) => {
          const next = [...(prev || []), payload];
          return next.slice(-60);
        });
      } catch (e) {
        // ignore polling errors
      }
    };
    pollTelemetry();
    timer = setInterval(pollTelemetry, 5000);
    return () => {
      cancelled = true;
      if (timer) clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    const integrity = computeSystemIntegrity(systemRows, eventMetadataRows);
    setSystemIntegrity(integrity);
  }, [systemRows, eventMetadataRows]);

  // Function to fetch real data from backend
  const fetchRealData = async () => {
    setDataLoading(true);
    setErrorMessage(null);
    let hasAnyData = false;
    try {
      // Run a fresh scrape, then reload aggregated historical data for all views.
      const scrapeResponse = await axios.post(`${API_BASE}/scrape/start`, scrapeConfig);
      setScrapedData(scrapeResponse.data);
      if (Array.isArray(scrapeResponse?.data?.scraper_logs)) {
        const liveRows = scrapeResponse.data.scraper_logs.map((row) => ({
          ...row,
          ts: row?.timestamp || row?.ts || row?.created_at || row?.createdAt || null,
        }));
        setScraperLogRows(liveRows);
      }
      const hasHistorical = await loadHistoricalData(scrapeResponse?.data?.case_id || null);
      const hasLogs = await loadScraperLogs(scrapeResponse?.data?.case_id, scrapeResponse?.data?.host_key);
      await loadScrapeHistorySummaries();
      syncHistoricalMetaWithScrape(scrapeResponse?.data);
      hasAnyData = hasHistorical || hasLogs;
      if (!hasLogs) {
        await loadScraperLogs();
      }

      // Fetch system telemetry
      try {
        const telemetryResponse = await axios.get(`${API_BASE}/scrape/system-telemetry`);
        setSystemTelemetry(telemetryResponse.data);
      } catch (telemError) {
        console.error('Telemetry fetch error:', telemError);
      }

      // Fetch privilege status
      try {
        const privResponse = await axios.get(`${API_BASE}/scrape/privilege-status`);
        setPrivilegeStatus(privResponse.data);
      } catch (privError) {
        console.error('Privilege check error:', privError);
      }

    } catch (error) {
      console.error('Failed to fetch real data:', error);
      setScrapedData(null);
      const statusCode = Number(error?.response?.status || 0);
      const isAuthError = statusCode === 401 || statusCode === 403;
      setErrorMessage({
        title: isAuthError ? 'Authentication required' : 'Cannot reach backend',
        message: isAuthError
          ? 'Your admin session is missing or expired. Sign in again to run Live Scan.'
          : (error.code === 'ERR_NETWORK'
              ? 'Backend may be offline. Start it with: cd backend && python main.py'
              : (error.response?.data?.detail || error.message)),
        instructions: isAuthError
          ? 'Return to login and authenticate as admin, then retry Start Live Scan.'
          : 'Ensure the backend runs on http://localhost:5006'
      });
      const hasHistorical = await loadHistoricalData();
      const hasLogs = await loadScraperLogs();
      await loadScrapeHistorySummaries();
      hasAnyData = hasHistorical || hasLogs;
      if (hasAnyData) {
        setErrorMessage((prev) => ({
          title: prev?.title || 'Live scan failed',
          message: `${prev?.message || 'Unable to run a fresh scrape.'} Showing the latest stored dataset instead.`,
          instructions: 'Fix backend permissions/connectivity, then run Start Live Scan again.'
        }));
      }
    }

    if (!hasAnyData) {
      clearLiveData();
    }
    setDataLoading(false);
  };

  const checkBackendStatus = async () => {
    try {
      const response = await axios.get(`${API_BASE.replace('/api', '')}/health`);
      setBackendStatus(response.data);
      setBackendReachable(true);
    } catch (error) {
      console.error('Backend status check failed:', error);
      setBackendReachable(false);
    }
  };

  const checkPrivilegeStatus = async () => {
    try {
      const response = await axios.get(`${API_BASE}/scrape/privilege-status`);
      if (!response.data.has_admin) {
        setPrivilegeStatus(response.data);
      }
    } catch (error) {
      console.error('Privilege check failed:', error);
    }
  };

  const handleStartScrape = async () => {
    setScrapingInProgress(true);
    try {
      await fetchRealData();
    } finally {
      setScrapingInProgress(false);
    }
  };

  const handleAIAnalytics = async () => {
    setAiDashboardOpen(true);
    setAiAnalyzing(true);

    const datasets = { eventMetadataRows, processRows, networkRows, registryRows, fileRows, systemRows };
    const metricsSnapshot = computeMetrics({ ...datasets, authRows });

    try {
      // If backend was already seen as unreachable, skip remote calls and use offline analytics
      if (!backendReachable) {
        const offline = buildOfflineAnalytics(datasets);
        setAiAnalysis({ ...(offline || {}), metrics: metricsSnapshot });
        setAiAnalyzing(false);
        return;
      }

      try {
        const llmResp = await axios.get(`${API_BASE}/llm/status`);
        setLlmStatus(llmResp?.data || null);
      } catch (err) {
        setLlmStatus(null);
      }
      const liveAnalysis = scrapedData?.analysis;
      const hasLiveAnalysis = liveAnalysis && (
        Number.isFinite(Number(liveAnalysis?.score ?? liveAnalysis?.risk_score))
        || Array.isArray(liveAnalysis?.findings)
        || Boolean(liveAnalysis?.summary)
        || Boolean(liveAnalysis?.llm_summary)
      );

      if (hasLiveAnalysis) {
        setAiAnalysis({
          risk_score: Number(liveAnalysis?.score ?? liveAnalysis?.risk_score ?? 0),
          risk: String(liveAnalysis?.level ?? liveAnalysis?.risk_level ?? 'LOW').toUpperCase(),
          summary: liveAnalysis?.llm_summary || liveAnalysis?.summary || '',
          findings: Array.isArray(liveAnalysis?.findings) ? liveAnalysis.findings : [],
          alerts: Array.isArray(liveAnalysis?.findings) ? liveAnalysis.findings : [],
          analysis: liveAnalysis?.llm_summary || liveAnalysis?.summary || '',
          recommendations: Array.isArray(liveAnalysis?.recommendations) ? liveAnalysis.recommendations : [],
          source: 'live_scan_full',
        });
      }

      const response = await axios.post(`${API_BASE}/analysis/process-tree`, {
        artifacts: scrapedData?.artifacts || null,
        processes: scrapedData?.artifacts?.processes || null,
        case_id: scrapedData?.case_id || historicalMeta?.selectedCaseId || null,
      });
      const apiData = response?.data || {};
      if (hasLiveAnalysis) {
        const mergedFindings = Array.isArray(apiData?.findings) && apiData.findings.length > 0
          ? apiData.findings
          : (Array.isArray(liveAnalysis?.findings) ? liveAnalysis.findings : []);
        setAiAnalysis((prev) => ({
          ...(prev || {}),
          ...apiData,
          source: apiData?.source || 'ai_backend',
          findings: mergedFindings,
          alerts: mergedFindings,
          summary: apiData?.summary || prev?.summary || '',
          analysis: apiData?.analysis || prev?.analysis || '',
          recommendations: Array.isArray(apiData?.recommendations) && apiData.recommendations.length > 0
            ? apiData.recommendations
            : (Array.isArray(prev?.recommendations) ? prev.recommendations : []),
        }));
      } else {
        setAiAnalysis({ ...apiData, source: apiData?.source || 'ai_backend' });
      }
      setAiAnalysis((prev) => ({ ...(prev || {}), metrics: metricsSnapshot }));
    } catch (error) {
      console.error('AI analysis failed:', error);
      const fallback = buildOfflineAnalytics(datasets);
      setAiAnalysis(fallback);
    } finally {
      setAiAnalyzing(false);
    }
  };

  const csvEscape = (value) => {
    if (value === null || value === undefined) return '';
    const raw = typeof value === 'object' ? JSON.stringify(value) : String(value);
    return /[",\r\n]/.test(raw) ? `"${raw.replace(/"/g, '""')}"` : raw;
  };

  const buildExportRows = () => {
    const datasets = [
      { name: 'events', rows: eventMetadataRows },
      { name: 'processes', rows: processRows },
      { name: 'network', rows: networkRows },
      { name: 'registry', rows: registryRows },
      { name: 'files', rows: fileRows },
      { name: 'auth', rows: authRows },
      { name: 'system', rows: systemRows },
      { name: 'scraper_logs', rows: scraperLogRows }
    ];

    const combined = [];
    datasets.forEach(({ name, rows }) => {
      (Array.isArray(rows) ? rows : []).forEach((row, index) => {
        combined.push({
          dataset: name,
          row_index: index + 1,
          ...(row || {})
        });
      });
    });

    return combined;
  };

  const handleExportCsv = () => {
    const exportRows = buildExportRows();
    if (exportRows.length === 0) {
      alert('No scraped data available to export. Run Live Scan first.');
      return;
    }

    const dynamicHeaders = Array.from(
      exportRows.reduce((set, row) => {
        Object.keys(row).forEach((key) => set.add(key));
        return set;
      }, new Set(['dataset', 'row_index']))
    );

    const orderedHeaders = [
      'dataset',
      'row_index',
      ...dynamicHeaders.filter((key) => key !== 'dataset' && key !== 'row_index')
    ];

    const lines = [
      orderedHeaders.join(','),
      ...exportRows.map((row) => orderedHeaders.map((header) => csvEscape(row[header])).join(','))
    ];

    const csv = lines.join('\r\n');
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const fileName = `live-sentinel-scrape-${stamp}.csv`;
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = fileName;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  };

  const hasExportableData = [
    eventMetadataRows,
    processRows,
    networkRows,
    registryRows,
    fileRows,
    authRows,
    systemRows,
    scraperLogRows
  ].some((rows) => Array.isArray(rows) && rows.length > 0);

  const hasIntegrityData = systemRows.length > 0 || eventMetadataRows.length > 0;
  const integrityBadge = getIntegrityBadge(systemIntegrity);
  const integrityDisplay = hasIntegrityData ? `${systemIntegrity}%` : 'N/A';
  const backendHealthy = backendStatus && (backendStatus.status === 'ok' || backendStatus.status === 'online' || backendStatus.status === 'healthy' || backendStatus.ok === true);
  const backendLabel = backendHealthy ? 'Backend Online' : backendStatus ? 'Backend Degraded' : 'Backend Offline';
  const aiFindings = Array.isArray(aiAnalysis?.findings)
    ? aiAnalysis.findings
    : Array.isArray(aiAnalysis?.alerts)
      ? aiAnalysis.alerts
      : [];
  const aiRecommendations = Array.isArray(aiAnalysis?.recommendations) ? aiAnalysis.recommendations : [];
  const aiSummary = aiAnalysis?.summary || aiAnalysis?.analysis || '';
  const aiRiskScore = aiAnalysis?.risk_score ?? aiAnalysis?.risk ?? null;
  const aiMetrics = aiAnalysis?.metrics || computeMetrics({
    eventMetadataRows,
    processRows,
    networkRows,
    registryRows,
    fileRows,
    systemRows,
    authRows,
  });
  const selectedMetricIds = aiMetricScope === 'all'
    ? metricConfig.map((m) => m.id)
    : [aiMetricScope];
  const preventionSnapshot = useMemo(
    () => computePreventionSnapshot({ processRows, networkRows, registryRows }),
    [processRows, networkRows, registryRows]
  );
  const aiAnalyzedProcessCount = countProcessNodes(scrapedData?.artifacts?.processes?.root_processes || []);
  const option2Status = moduleStatus?.option2 || null;
  const latestHistoryEntry = Array.isArray(historyEntries) && historyEntries.length > 0 ? historyEntries[0] : null;
  const historyCount = Array.isArray(historyEntries) ? historyEntries.length : 0;
  const packetCaptureSummary = scrapedData?.artifacts?.network?.packet_capture || null;
  const formatStatusTime = (value) => {
    return formatTimestamp(value);
  };

  return (
    <div className="space-y-8 relative">

      {/* Header Section */}
      <div className="glass-card rounded-2xl p-6 border border-slate-200">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-2xl font-bold text-slate-800 mb-2">Live System Scraping</h2>
            <p className="text-slate-400">Collect and analyze system artifacts in real-time from your system</p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <div
              className={`px-3 py-1.5 rounded-full text-xs font-semibold border flex items-center gap-2 ${backendHealthy ? 'bg-emerald-500/20 border-emerald-400/40 text-emerald-400' : 'bg-red-500/20 border-red-400/40 text-red-400'
                }`}
            >
              {backendHealthy ? <CheckCircle className="h-3.5 w-3.5" /> : <AlertTriangle className="h-3.5 w-3.5" />}
              <span>{backendLabel}</span>
            </div>
            <div className={`px-3 py-1.5 rounded-full text-xs font-semibold border ${integrityBadge.bg} ${integrityBadge.color}`}>
              Integrity {integrityDisplay}
            </div>
            <div className={`px-3 py-1.5 rounded-full text-xs font-semibold border ${
              historicalMeta?.isFreshScan ? 'bg-emerald-500/20 border-emerald-400/40 text-emerald-500' : 'bg-amber-500/20 border-amber-400/40 text-amber-500'
            }`}>
              Last scan {historicalMeta?.selectedTimestamp ? `${formatTimestamp(historicalMeta.selectedTimestamp)} (${formatAge(historicalMeta?.dataAgeSeconds)})` : 'N/A'}
            </div>
            {packetCaptureSummary && (
              <div
                className={`px-3 py-1.5 rounded-full text-xs font-semibold border ${
                  packetCaptureSummary.status === 'ok'
                    ? 'bg-cyan-500/20 border-cyan-400/40 text-cyan-500'
                    : packetCaptureSummary.status === 'permission_required'
                      ? 'bg-amber-500/20 border-amber-400/40 text-amber-500'
                      : 'bg-slate-500/20 border-slate-400/40 text-slate-500'
                }`}
              >
                Packet capture: {packetCaptureSummary.status === 'ok'
                  ? `${Number(packetCaptureSummary.captured_packets || 0)} packets`
                  : packetCaptureSummary.status}
              </div>
            )}
            <div
              className={`px-3 py-1.5 rounded-full text-xs font-semibold border ${
                preventionSnapshot.totalActions > 0
                  ? 'bg-red-500/15 border-red-400/40 text-red-500'
                  : 'bg-emerald-500/15 border-emerald-400/40 text-emerald-600'
              }`}
              title={`Terminated: ${preventionSnapshot.terminatedProcesses}, Blocked conns: ${preventionSnapshot.blockedConnections}, Quarantined keys: ${preventionSnapshot.quarantinedKeys}`}
            >
              Attack Prevention: {preventionSnapshot.totalActions > 0 ? `${preventionSnapshot.totalActions} actions` : 'Benign'}
            </div>
            <button
              onClick={handleStartScrape}
              disabled={scrapingInProgress}
              className={`px-6 py-3 rounded-xl font-semibold flex items-center space-x-2 transition-all duration-300 ${scrapingInProgress
                  ? 'bg-slate-300 cursor-not-allowed text-slate-600'
                  : 'bg-gradient-to-r from-sky-500 to-sky-600 hover:from-sky-600 hover:to-sky-700 text-slate-800 shadow-sky'
                }`}
            >
              {scrapingInProgress ? (
                <>
                  <Loader2 className="h-5 w-5 animate-spin" />
                  <span>Scraping...</span>
                </>
              ) : (
                <>
                  <Play className="h-5 w-5" />
                  <span>Start Live Scan</span>
                </>
              )}
            </button>
            <button
              onClick={handleExportCsv}
              disabled={!hasExportableData || scrapingInProgress || dataLoading}
              className={`px-5 py-3 rounded-xl font-semibold flex items-center space-x-2 transition-all duration-300 border ${!hasExportableData || scrapingInProgress || dataLoading
                  ? 'bg-slate-300/50 border-slate-300/40 cursor-not-allowed text-slate-600'
                  : 'bg-blue-50 border-blue-300 text-blue-700 hover:bg-blue-100'
                }`}
            >
              <Download className="h-5 w-5" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>
        <div className="mt-4 grid grid-cols-1 lg:grid-cols-2 gap-3">
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
            <div className="flex items-center justify-between">
              <p className="text-xs uppercase tracking-wide text-cyan-700">Historical Artifacts Status</p>
              <span className="text-xs text-slate-400">Last run: {formatStatusTime(option2Status?.last_run_at)}</span>
            </div>
            <div className="mt-2 grid grid-cols-3 gap-2 text-xs">
              <div className="rounded-lg bg-slate-100 p-2">
                <p className="text-slate-400">Total</p>
                <p className="text-cyan-700 font-semibold">{option2Status?.total_records ?? 0}</p>
              </div>
              <div className="rounded-lg bg-slate-100 p-2">
                <p className="text-slate-400">UserAssist</p>
                <p className="text-slate-700 font-semibold">{option2Status?.user_assist_count ?? 0}</p>
              </div>
              <div className="rounded-lg bg-slate-100 p-2">
                <p className="text-slate-400">Prefetch</p>
                <p className="text-slate-700 font-semibold">{option2Status?.prefetch_count ?? 0}</p>
              </div>
              <div className="rounded-lg bg-slate-100 p-2">
                <p className="text-slate-400">Tasks</p>
                <p className="text-slate-700 font-semibold">{option2Status?.task_scheduler_count ?? 0}</p>
              </div>
              <div className="rounded-lg bg-slate-100 p-2">
                <p className="text-slate-400">File Hist</p>
                <p className="text-slate-700 font-semibold">{option2Status?.file_history_count ?? 0}</p>
              </div>
              <div className="rounded-lg bg-slate-100 p-2">
                <p className="text-slate-400">Timeline</p>
                <p className="text-slate-700 font-semibold">{option2Status?.timeline_count ?? 0}</p>
              </div>
            </div>
            {(option2Status?.warnings || []).length > 0 && (
              <p className="mt-2 text-xs text-amber-300">
                {(option2Status.warnings || []).slice(0, 2).join(' | ')}
              </p>
            )}
          </div>
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
            <div className="flex items-center justify-between">
              <p className="text-xs uppercase tracking-wide text-cyan-700">Persisted Scan History</p>
              <span className="text-xs text-slate-400">Stored: {historyCount}</span>
            </div>
            <div className="mt-2 grid grid-cols-2 gap-2 text-xs">
              <div className="rounded-lg bg-slate-100 p-2">
                <p className="text-slate-400">Latest Case</p>
                <p className="text-slate-700 font-semibold truncate" title={latestHistoryEntry?.case_id || ''}>
                  {latestHistoryEntry?.case_id || 'N/A'}
                </p>
              </div>
              <div className="rounded-lg bg-slate-100 p-2">
                <p className="text-slate-400">Latest Risk</p>
                <p className="text-slate-700 font-semibold">
                  {Number.isFinite(Number(latestHistoryEntry?.risk_score)) ? Number(latestHistoryEntry?.risk_score) : 0}
                </p>
              </div>
              <div className="rounded-lg bg-slate-100 p-2">
                <p className="text-slate-400">Latest Time</p>
                <p className="text-slate-700 font-semibold truncate" title={formatStatusTime(latestHistoryEntry?.timestamp)}>
                  {formatStatusTime(latestHistoryEntry?.timestamp)}
                </p>
              </div>
              <div className="rounded-lg bg-slate-100 p-2">
                <p className="text-slate-400">Findings</p>
                <p className="text-slate-700 font-semibold">
                  {Number.isFinite(Number(latestHistoryEntry?.findings_count)) ? Number(latestHistoryEntry?.findings_count) : 0}
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* System Telemetry */}
      {systemTelemetry && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div className="glass-panel rounded-xl p-4 border border-slate-200">
              <p className="text-slate-600 text-sm">CPU Usage</p>
              <p className="text-2xl font-bold text-sky-600">{systemTelemetry?.cpu_percent != null ? `${systemTelemetry.cpu_percent.toFixed(1)}%` : '�'}</p>
            </div>
            <div className="glass-panel rounded-xl p-4 border border-slate-200">
              <p className="text-slate-600 text-sm">Memory Usage</p>
              <p className="text-2xl font-bold text-sky-600">{systemTelemetry?.memory_percent != null ? `${systemTelemetry.memory_percent.toFixed(1)}%` : '�'}</p>
            </div>
            <div className="glass-panel rounded-xl p-4 border border-slate-200">
              <p className="text-slate-600 text-sm">Events Collected</p>
              <p className="text-2xl font-bold text-emerald-600">{eventMetadataRows.length}</p>
            </div>
            <div className="glass-panel rounded-xl p-4 border border-slate-200">
              <p className="text-slate-600 text-sm">Integrity Score</p>
              <p className="text-2xl font-bold text-amber-600">{integrityDisplay}</p>
            </div>
          </div>
          <div className="glass-panel rounded-xl p-4 border border-slate-200">
            <div className="flex items-center justify-between mb-2">
              <p className="text-slate-600 text-sm">Live CPU / Memory</p>
              <span className="text-xs text-slate-400">{telemetryHistory.length} samples</span>
            </div>
            <div className="h-56">
              <Line
                data={getTelemetrySeries()}
                options={{
                  ...chartOptions,
                  scales: {
                    ...chartOptions.scales,
                    y: { ...(chartOptions.scales?.y || {}), min: 0, max: 100 }
                  }
                }}
              />
            </div>
          </div>
        </div>
      )}
      {/* Loading / Empty State */}
      {dataLoading && (
        <div className="glass-panel border border-slate-200 rounded-xl p-8 text-center">
          <Loader2 className="h-12 w-12 text-sky-500 mx-auto mb-4 animate-spin" />
          <p className="text-slate-700 font-medium">Collecting system data...</p>
          <p className="text-slate-500 text-sm mt-1">Scanning processes, registry, network, and event logs</p>
        </div>
      )}
      {!dataLoading && eventMetadataRows.length === 0 && processRows.length === 0 && networkRows.length === 0 && registryRows.length === 0 && fileRows.length === 0 && authRows.length === 0 && systemRows.length === 0 && scraperLogRows.length === 0 && !scrapingInProgress && (
        <div className="glass-panel border border-slate-200 rounded-xl p-8 text-center">
          <div className="w-16 h-16 rounded-2xl bg-sky-100 flex items-center justify-center mx-auto mb-4">
            <Activity className="h-8 w-8 text-sky-500" />
          </div>
          <p className="text-slate-700 font-semibold text-lg">No data collected yet</p>
          <p className="text-slate-500 mt-2 max-w-md mx-auto">Start a Live Scan to collect processes, registry, network connections, and event logs from your system. Ensure the backend is running on port 5006.</p>
          <button
            onClick={handleStartScrape}
            className="mt-6 px-6 py-3 bg-gradient-to-r from-cyan-500 to-sky-600 hover:from-cyan-400 hover:to-sky-500 text-white font-semibold rounded-xl transition shadow-neon border border-cyan-400/30"
          >
            Start Live Scan
          </button>
        </div>
      )}

      {/* Charts Grid - show only when we have real scraped data */}
      {!dataLoading && (eventMetadataRows.length > 0 || processRows.length > 0 || networkRows.length > 0 || registryRows.length > 0 || fileRows.length > 0 || authRows.length > 0 || systemRows.length > 0) && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">

            {/* Event Timeline Chart */}
            <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                  <span className="w-2 h-2 bg-cyan-400 rounded-full mr-2 animate-pulse"></span>
                  Event Timeline
                </h3>
              </div>
              <div style={{ height: 200 }}>
                <Line data={getTimelineData()} options={chartOptions} />
              </div>
            </div>

            {/* Event ID Distribution */}
            <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                  <span className="w-2 h-2 bg-sky-500 rounded-full mr-2"></span>
                  Event ID Distribution
                </h3>
              </div>
              <div style={{ height: 200 }}>
                <Bar data={getEventIDBarData()} options={chartOptions} />
              </div>
            </div>

            {/* Event Sources */}
            <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                  <span className="w-2 h-2 bg-emerald-500 rounded-full mr-2"></span>
                  Event Sources
                </h3>
              </div>
              <div style={{ height: 200 }}>
                <Doughnut data={getSourcePieData()} options={pieChartOptions} />
              </div>
            </div>

            {/* Severity Distribution */}
            <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                  <span className="w-2 h-2 bg-amber-500 rounded-full mr-2"></span>
                  Severity Level
                </h3>
              </div>
              <div style={{ height: 200 }}>
                <Bar data={getSeverityData()} options={chartOptions} />
              </div>
            </div>

            {/* Network Activity */}
            <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                  <span className="w-2 h-2 bg-orange-500 rounded-full mr-2"></span>
                  Network Activity
                </h3>
              </div>
              <div style={{ height: 200 }}>
                <Pie data={getNetworkData()} options={pieChartOptions} />
              </div>
            </div>

            {/* Authentication Timeline */}
            <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                  <span className="w-2 h-2 bg-yellow-400 rounded-full mr-2 animate-pulse"></span>
                  Auth Timeline
                </h3>
              </div>
              <div style={{ height: 200 }}>
                <Line data={getAuthTimelineData()} options={chartOptions} />
              </div>
            </div>
          </div>

          {/* Threat Signal Charts */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                  <span className="w-2 h-2 bg-emerald-500 rounded-full mr-2"></span>
                  File Change Timeline
                </h3>
              </div>
              <div style={{ height: 200 }}>
                <Line data={getFileTimelineData()} options={chartOptions} />
              </div>
            </div>

            <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                  <span className="w-2 h-2 bg-emerald-500 rounded-full mr-2"></span>
                  Security Change Timeline
                </h3>
              </div>
              <div style={{ height: 200 }}>
                <Line data={getSystemChangeData()} options={chartOptions} />
              </div>
            </div>
          </div>
        </>
      )}

      {/* Data Explorer - show only when we have real scraped data */}
      {!dataLoading && (eventMetadataRows.length > 0 || processRows.length > 0 || networkRows.length > 0 || registryRows.length > 0 || fileRows.length > 0 || authRows.length > 0 || systemRows.length > 0 || scraperLogRows.length > 0) && (
        <div className="glass-panel rounded-2xl border border-slate-200 overflow-hidden">
          <div className="p-4 border-b border-slate-200 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <h3 className="text-lg font-semibold text-slate-800">Data Explorer</h3>
            <div className="flex flex-wrap gap-2">
                {[
                  { id: 'events', label: 'Events', icon: Activity, count: eventMetadataRows.length },
                  { id: 'processes', label: 'Processes', icon: TrendingUp, count: processRows.length },
                  { id: 'network', label: 'Network', icon: PieChart, count: networkRows.length },
                  { id: 'files', label: 'Files', icon: CheckCircle, count: fileRows.length },
                  { id: 'registry', label: 'Registry', icon: Lock, count: registryRows.length },
                  { id: 'auth', label: 'Auth', icon: Shield, count: authRows.length },
                  { id: 'system', label: 'System', icon: AlertTriangle, count: systemRows.length },
                  { id: 'scraper_logs', label: 'Scraper Logs', icon: RefreshCw, count: scraperLogRows.length },
                ].map((tab) => {
                const Icon = tab.icon;
                const active = activeDataView === tab.id;
                return (
                  <button
                    key={tab.id}
                    onClick={() => setActiveDataView(tab.id)}
                    className={`px-3 py-1.5 rounded-full text-xs font-semibold border flex items-center gap-2 transition-all ${active
                        ? 'bg-blue-50 border-blue-300 text-blue-700'
                        : 'bg-slate-50 border-slate-200 text-slate-400 hover:border-blue-300'
                      }`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                    <span>{tab.label}</span>
                    <span className="text-slate-400">{tab.count}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="overflow-x-auto">
            {activeDataView === 'events' && (
              <table className="w-full">
                <thead className="bg-slate-100 border-b border-slate-200">
                  <tr>
                    <th className="p-3 text-left text-xs font-semibold text-sky-600 uppercase tracking-wider">Event ID</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Timestamp</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Source</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Level</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Computer</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-sky-100">
                  {eventMetadataRows.length === 0 ? (
                    <tr><td colSpan="5" className="p-8 text-center text-slate-500">
                      No events collected. Click <strong className="text-cyan-400">Start Live Scan</strong> above to collect. Run the backend with <strong>elevated privileges</strong> for full security event visibility.
                    </td></tr>
                  ) : eventMetadataRows.slice(0, rowsToShow).map((r, i) => (
                    <tr key={i} className="hover:bg-slate-50 transition-colors">
                      <td className="p-3 text-sm font-mono text-sky-600">{r.EventID}</td>
                      <td className="p-3 text-sm text-slate-700">{formatTimestamp(r.Timestamp)}</td>
                      <td className="p-3 text-sm text-slate-700">{r.Source}</td>
                      <td className="p-3">
                        <span className={`px-2 py-1 rounded-full text-xs font-medium ${r.Level === 'Critical' ? 'bg-red-500/20 text-red-400 border border-red-500/30' :
                            r.Level === 'Error' ? 'bg-orange-500/20 text-orange-400 border border-orange-500/30' :
                              r.Level === 'Warning' ? 'bg-yellow-500/20 text-yellow-400 border border-yellow-500/30' :
                                'bg-green-500/20 text-green-400 border border-green-500/30'
                          }`}>
                          {r.Level}
                        </span>
                      </td>
                      <td className="p-3 text-sm text-slate-600">{r.Computer}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {activeDataView === 'processes' && (
              <table className="w-full">
                <thead className="bg-slate-100 border-b border-slate-200">
                  <tr>
                    <th className="p-3 text-left text-xs font-semibold text-sky-600 uppercase tracking-wider">PID</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Process</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Parent PID</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Executable</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Flags</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-sky-100">
                  {processRows.length === 0 ? (
                    <tr><td colSpan="5" className="p-8 text-center text-slate-500">No processes. Run Live Scan.</td></tr>
                  ) : processRows.slice(0, rowsToShow).map((r, i) => (
                    <tr key={i} className="hover:bg-slate-50 transition-colors">
                      <td className="p-3 text-sm font-mono text-sky-600">{r.pid}</td>
                      <td className="p-3 text-sm text-slate-700 font-medium">{r.name || '—'}</td>
                      <td className="p-3 text-sm text-slate-400">{r.ppid ?? '—'}</td>
                      <td className="p-3 text-sm text-slate-600 truncate max-w-[200px]" title={r.exe}>{r.exe || '—'}</td>
                      <td className="p-3 text-sm text-slate-500">
                        {(r.forensic_flags || []).length
                          ? (r.forensic_flags || []).join(', ')
                          : ((r.context_flags || []).length ? (r.context_flags || []).join(', ') : 'CLEAN')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {activeDataView === 'network' && (
              <table className="w-full">
                <thead className="bg-slate-100 border-b border-slate-200">
                  <tr>
                    <th className="p-3 text-left text-xs font-semibold text-sky-600 uppercase tracking-wider">Remote IP</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Port</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Protocol</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Bytes Sent</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Flags</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-sky-100">
                  {networkRows.length === 0 ? (
                    <tr><td colSpan="5" className="p-8 text-center text-slate-500">No network connections. Run Live Scan. (Admin may be required)</td></tr>
                  ) : networkRows.slice(0, rowsToShow).map((r, i) => (
                    <tr key={i} className="hover:bg-slate-50 transition-colors">
                      <td className="p-3 text-sm text-slate-700 font-mono">{r.RemoteIP || r.remote_ip || '—'}</td>
                      <td className="p-3 text-sm text-slate-600">{r.RemotePort ?? r.remote_port ?? '—'}</td>
                      <td className="p-3 text-sm text-slate-700">{r.Protocol || r.protocol || '—'}</td>
                      <td className="p-3 text-sm text-slate-400">{`${Math.round((r.BytesSent ?? r.bytes_sent ?? 0) / 1024)} KB`}</td>
                      <td className="p-3 text-sm text-slate-500">
                        {(r.forensic_flags || []).length
                          ? (r.forensic_flags || []).join(', ')
                          : ((r.context_flags || []).length ? (r.context_flags || []).join(', ') : 'CLEAN')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {activeDataView === 'files' && (
              <table className="w-full">
                <thead className="bg-slate-100 border-b border-slate-200">
                  <tr>
                    <th className="p-3 text-left text-xs font-semibold text-sky-600 uppercase tracking-wider">File Path</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Operation</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Size</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Run Count</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-sky-100">
                  {fileRows.length === 0 ? (
                    <tr><td colSpan="4" className="p-8 text-center text-slate-500">No file records. Run Live Scan (Prefetch, File History).</td></tr>
                  ) : fileRows.slice(0, rowsToShow).map((r, i) => (
                    <tr key={i} className="hover:bg-slate-50 transition-colors">
                      <td className="p-3 text-sm text-slate-700 truncate max-w-[300px]" title={r.FilePath}>{r.FilePath || '—'}</td>
                      <td className="p-3 text-sm text-slate-700">{r.Operation || '—'}</td>
                      <td className="p-3 text-sm text-slate-400">{(r.Size ?? r.size_bytes) != null ? `${Math.round((r.Size || r.size_bytes || 0) / 1024)} KB` : '—'}</td>
                      <td className="p-3 text-sm text-slate-500">{r.run_count != null ? r.run_count : (r.deleted ? 'deleted' : 0)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {activeDataView === 'registry' && (
              <table className="w-full">
                <thead className="bg-slate-100 border-b border-slate-200">
                  <tr>
                    <th className="p-3 text-left text-xs font-semibold text-sky-600 uppercase tracking-wider">Key Path</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Value Name</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Data</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-sky-100">
                  {registryRows.length === 0 ? (
                    <tr><td colSpan="3" className="p-8 text-center text-slate-500">No registry entries. Run Live Scan with admin rights.</td></tr>
                  ) : registryRows.slice(0, rowsToShow).map((r, i) => (
                    <tr key={i} className="hover:bg-slate-50 transition-colors">
                      <td className="p-3 text-sm text-slate-700 font-mono truncate max-w-[250px]" title={r.KeyPath}>{r.KeyPath || '—'}</td>
                      <td className="p-3 text-sm text-slate-600">{r.ValueName || '—'}</td>
                      <td className="p-3 text-sm text-slate-500 truncate max-w-[200px]" title={r.Data}>{r.Data || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {activeDataView === 'auth' && (
              <table className="w-full">
                <thead className="bg-slate-100 border-b border-slate-200">
                  <tr>
                    <th className="p-3 text-left text-xs font-semibold text-sky-600 uppercase tracking-wider">User</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Logon Type</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Status</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-sky-100">
                  {(authRows.length === 0 ? mockAuthRows : authRows).slice(0, rowsToShow).map((r, i) => (
                    <tr key={i} className="hover:bg-slate-50 transition-colors">
                      <td className="p-3 text-sm text-slate-700 font-mono truncate max-w-[180px]" title={r.User}>{r.User || '—'}</td>
                      <td className="p-3 text-sm text-slate-700">{r.LogonType || '—'}</td>
                      <td className="p-3 text-sm"><span className={`px-2 py-1 rounded-full text-xs font-medium ${r.Status === 'Failure' ? 'bg-red-500/20 text-red-400' : 'bg-green-500/20 text-green-400'}`}>{r.Status || '—'}</span></td>
                      <td className="p-3 text-sm text-slate-500">{r.Timestamp ? formatTimestamp(r.Timestamp) : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {activeDataView === 'system' && (
              <table className="w-full">
                <thead className="bg-slate-100 border-b border-slate-200">
                  <tr>
                    <th className="p-3 text-left text-xs font-semibold text-sky-600 uppercase tracking-wider">Type</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Action</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Detail</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-sky-100">
                  {systemRows.length === 0 ? (
                    <tr><td colSpan="4" className="p-8 text-center text-slate-500">No system events. Run Live Scan for 1102, 7045, 4698, 4719, Timeline, Tasks.</td></tr>
                  ) : systemRows.slice(0, rowsToShow).map((r, i) => (
                    <tr key={i} className="hover:bg-slate-50 transition-colors">
                      <td className="p-3 text-sm text-slate-700">{r.Type || '—'}</td>
                      <td className="p-3 text-sm text-slate-700">{r.Action || '—'}</td>
                      <td className="p-3 text-sm text-slate-500 truncate max-w-[250px]" title={r.Detail}>{r.Detail || '—'}</td>
                      <td className="p-3 text-sm text-slate-500">{r.Timestamp ? formatTimestamp(r.Timestamp) : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {activeDataView === 'scraper_logs' && (
              <table className="w-full">
                <thead className="bg-slate-100 border-b border-slate-200">
                  <tr>
                    <th className="p-3 text-left text-xs font-semibold text-sky-600 uppercase tracking-wider">Timestamp</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Module</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Level</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Message</th>
                    <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase tracking-wider">Evidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-sky-100">
                  {scraperLogRows.length === 0 ? (
                    <tr><td colSpan="5" className="p-8 text-center text-slate-500">No persisted scraper logs yet. Run Live Scan.</td></tr>
                  ) : scraperLogRows.slice(0, rowsToShow).map((r, i) => (
                    <tr key={i} className="hover:bg-slate-50 transition-colors">
                      <td className="p-3 text-sm text-slate-600">{r.ts ? formatTimestamp(r.ts) : '—'}</td>
                      <td className="p-3 text-sm text-slate-700">{r.module || 'scraper'}</td>
                      <td className="p-3 text-sm">
                        <span className={`px-2 py-1 rounded-full text-xs font-medium ${
                          (r.level || '').toLowerCase() === 'warning'
                            ? 'bg-amber-500/20 text-amber-500'
                            : (r.level || '').toLowerCase() === 'error'
                              ? 'bg-red-500/20 text-red-500'
                              : 'bg-slate-500/20 text-slate-600'
                        }`}>
                          {String(r.level || 'info').toUpperCase()}
                        </span>
                      </td>
                      <td className="p-3 text-sm text-slate-700 max-w-[420px] truncate" title={r.message}>{r.message || '—'}</td>
                      <td className="p-3 text-sm text-slate-500 font-mono">{r.evidence_ref || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

          </div>

          {activeDataView === 'events' && eventMetadataRows.length > rowsToShow && (
            <div className="p-4 border-t border-slate-200">
              <button
                onClick={() => setRowsToShow(prev => Math.min(eventMetadataRows.length, prev + 50))}
                className="text-sm text-sky-600 hover:text-sky-700 transition-colors font-medium"
              >
                Load more events...
              </button>
            </div>
          )}
          {activeDataView === 'scraper_logs' && scraperLogRows.length > rowsToShow && (
            <div className="p-4 border-t border-slate-200">
              <button
                onClick={() => setRowsToShow(prev => Math.min(scraperLogRows.length, prev + 50))}
                className="text-sm text-sky-600 hover:text-sky-700 transition-colors font-medium"
              >
                Load more scraper logs...
              </button>
            </div>
          )}
        </div>
      )}

      {/* Quick Actions */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <button
          onClick={handleAIAnalytics}
          disabled={aiAnalyzing}
          className="p-4 glass-panel rounded-xl border border-slate-200 hover:border-blue-300 transition-all duration-300 flex items-center justify-center space-x-2"
        >
          <BarChart3 className="h-5 w-5 text-purple-400" />
          <span className="text-slate-800 font-medium">AI Analysis</span>
        </button>

        <button
          onClick={handleReloadSavedData}
          disabled={scrapingInProgress || dataLoading}
          className="p-4 glass-panel rounded-xl border border-slate-200 hover:border-blue-300 transition-all duration-300 flex items-center justify-center space-x-2 disabled:opacity-50"
        >
          <RefreshCw className="h-5 w-5 text-cyan-400" />
          <span className="text-slate-800 font-medium">Reload Saved Data</span>
        </button>

        <button
          className="p-4 glass-panel rounded-xl border border-slate-200 hover:border-blue-300 transition-all duration-300 flex items-center justify-center space-x-2"
          onClick={() => setActiveDataView('system')}
        >
          <Shield className="h-5 w-5 text-green-400" />
          <span className="text-slate-800 font-medium">View Integrity</span>
        </button>
      </div>

      {aiDashboardOpen && (
        <div className="fixed inset-0 z-50 bg-slate-50/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="glass-card border border-slate-200 rounded-2xl w-full max-w-5xl max-h-[85vh] flex flex-col overflow-hidden">
            <div className="p-4 border-b border-slate-200 flex items-center justify-between">
              <div>
                <h3 className="text-lg font-semibold text-slate-800">AI Analysis Console</h3>
                <p className="text-sm text-slate-400">Process tree and anomaly summary</p>
                {llmStatus?.llm?.provider ? (
                  <p className="text-xs text-slate-500 mt-1">
                    Model: {llmStatus.llm.provider}
                    {llmStatus.llm.offline?.model ? ` | Offline: ${llmStatus.llm.offline.model}` : ''}
                    {llmStatus.llm.online?.model ? ` | Online: ${llmStatus.llm.online.model}` : ''}
                  </p>
                ) : null}
              </div>
              <button
                onClick={() => setAiDashboardOpen(false)}
                className="text-slate-500 hover:text-cyan-700 transition-colors"
              >
                Close
              </button>
            </div>
            <div className="p-6 space-y-6 overflow-y-auto">
              {aiAnalyzing && (
                <div className="flex items-center gap-3 text-slate-600">
                  <Loader2 className="h-5 w-5 animate-spin" />
                  <span>Running AI analysis...</span>
                </div>
              )}

              {!aiAnalyzing && aiAnalysis?.error && (
                <div className="bg-red-50 border border-red-500/30 rounded-xl p-4 text-red-700">
                  {aiAnalysis.message || 'AI analysis failed. Check backend logs for details.'}
                </div>
              )}

              {!aiAnalyzing && !aiAnalysis?.error && (
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div className="bg-slate-50 rounded-xl p-4 border border-slate-200">
                    <p className="text-slate-600 text-sm">Risk Score</p>
                    <p className="text-2xl font-bold text-orange-400">{aiRiskScore ?? 'N/A'}</p>
                  </div>
                  <div className="bg-slate-50 rounded-xl p-4 border border-slate-200">
                    <p className="text-slate-600 text-sm">Processes</p>
                    <p className="text-2xl font-bold text-cyan-400">{aiAnalyzedProcessCount || processRows.length}</p>
                  </div>
                  <div className="bg-slate-50 rounded-xl p-4 border border-slate-200">
                    <p className="text-slate-600 text-sm">Alerts</p>
                    <p className="text-2xl font-bold text-red-400">{aiFindings.length}</p>
                  </div>
                </div>
              )}

              {!aiAnalyzing && !aiAnalysis?.error && (
                <div className="bg-slate-50 rounded-xl p-4 border border-slate-200">
                  <p className="text-slate-600 text-sm mb-2">Summary</p>
                  <p className="text-slate-700">{aiSummary || 'No summary returned by the analysis service.'}</p>
                </div>
              )}

              {!aiAnalyzing && !aiAnalysis?.error && (
                <div className="bg-slate-50 rounded-xl p-4 border border-slate-200 space-y-3">
                  <div className="flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
                    <div>
                      <p className="text-slate-600 text-sm">Signal Breakdown</p>
                      <p className="text-xs text-slate-400">Choose chart style to focus the view.</p>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <select
                        value={aiMetricScope}
                        onChange={(e) => setAiMetricScope(e.target.value)}
                        className="text-xs border border-slate-200 rounded px-2 py-1 bg-white"
                      >
                        <option value="all">All Metrics</option>
                        {metricConfig.map((m) => (
                          <option key={m.id} value={m.id}>{m.label}</option>
                        ))}
                      </select>
                      <select
                        value={aiMetricChartType}
                        onChange={(e) => setAiMetricChartType(e.target.value)}
                        className="text-xs border border-slate-200 rounded px-2 py-1 bg-white"
                      >
                        <option value="bar">Bar</option>
                        <option value="line">Line</option>
                      </select>
                    </div>
                  </div>
                  <div style={{ height: 240 }}>
                    {(() => {
                      const selectedMetrics = aiMetricScope === 'all'
                        ? metricConfig.map((m) => m.id)
                        : [aiMetricScope];
                      const data = getAiMetricsChartData(aiMetrics, selectedMetrics, aiMetricChartType);
                      const options = dynamicAiMetricsChartOptions(data.labels, data?.meta?.suggestedMax);
                      // Always use Bar component as it supports mixed chart types via dataset.type
                      return <Bar data={data} options={options} />;
                    })()}
                  </div>
                </div>
              )}

              {!aiAnalyzing && !aiAnalysis?.error && aiFindings.length > 0 && (
                <div className="bg-slate-50 rounded-xl border border-slate-200 overflow-hidden">
                  <div className="p-3 border-b border-slate-200 text-sm text-slate-400">Findings</div>
                  <div className="divide-y divide-sky-100">
                    {aiFindings.slice(0, 10).map((finding, idx) => (
                      <div key={idx} className="p-3 text-sm text-slate-700">
                        {typeof finding === 'string' ? (
                          <div className="flex items-center justify-between">
                            <span>{finding}</span>
                            <span className="text-[10px] uppercase tracking-wide text-slate-400">System pattern</span>
                          </div>
                        ) : (
                          <div>
                            <p className="font-medium text-slate-800">
                              {String(finding?.type || 'finding').replace(/_/g, ' ')}
                            </p>
                            <p className="mt-1 text-slate-700">
                              {String(finding?.details || 'No details provided')}
                            </p>
                            <div className="mt-2 flex items-center gap-2 text-xs">
                              <span className={`px-2 py-0.5 rounded-full border ${
                                String(finding?.severity || '').toLowerCase() === 'critical'
                                  ? 'bg-red-50 text-red-700 border-red-200'
                                  : String(finding?.severity || '').toLowerCase() === 'high'
                                    ? 'bg-orange-50 text-orange-700 border-orange-200'
                                    : String(finding?.severity || '').toLowerCase() === 'medium'
                                      ? 'bg-amber-50 text-amber-700 border-amber-200'
                                      : 'bg-slate-100 text-slate-700 border-slate-200'
                              }`}>
                                {String(finding?.severity || 'info').toUpperCase()}
                              </span>
                              {finding?.evidence_ref ? (
                                <span className="font-mono text-slate-500">
                                  {String(finding.evidence_ref)}
                                </span>
                              ) : null}
                              <span className="text-[10px] uppercase tracking-wide text-slate-400">
                                {(finding?.origin || (aiAnalysis?.source?.includes('offline') ? 'system' : 'ai'))
                                  .replace('_', ' ')}
                              </span>
                            </div>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {!aiAnalyzing && !aiAnalysis?.error && aiFindings.length === 0 && (
                <div className="bg-emerald-50 border border-emerald-200 rounded-xl p-4 text-emerald-700 text-sm">
                  No verified malicious findings in the current scan. AI is running and reporting a clean/low-risk state from real artifacts.
                </div>
              )}

              {!aiAnalyzing && !aiAnalysis?.error && aiRecommendations.length > 0 && (
                <div className="bg-slate-50 rounded-xl border border-slate-200 overflow-hidden">
                  <div className="p-3 border-b border-slate-200 text-sm text-slate-400">Recommended Actions</div>
                  <div className="divide-y divide-sky-100">
                                        {aiRecommendations.slice(0, 8).map((item, idx) => (
                      <div key={idx} className="p-3 text-sm text-slate-700">
                        {typeof item === 'string' ? (
                          item
                        ) : (
                          <div>
                            <p className="font-medium text-slate-800">
                              {String(item?.title || item?.action || item?.recommendation || 'Recommended action')}
                            </p>
                            {item?.details || item?.reason ? (
                              <p className="mt-1 text-slate-700">
                                {String(item?.details || item?.reason)}
                              </p>
                            ) : null}
                            {item?.confidence || item?.priority ? (
                              <div className="mt-2 flex items-center gap-2 text-xs">
                                {item?.priority ? (
                                  <span className="px-2 py-0.5 rounded-full border bg-amber-50 text-amber-700 border-amber-200">
                                    Priority {Number(item.priority).toFixed(1)}
                                  </span>
                                ) : null}
                                {item?.confidence ? (
                                  <span className="px-2 py-0.5 rounded-full border bg-slate-100 text-slate-600 border-slate-200">
                                    {Math.round(Number(item.confidence) * 100)}% confidence
                                  </span>
                                ) : null}
                              </div>
                            ) : null}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function RecursiveProcessTree({ nodes, level = 0 }) {
  if (!nodes) return null;
  return (
    <div className="space-y-1">
      {nodes.map((node) => (
        <div key={node.pid}>
          <div
            className="flex items-center hover:bg-white/5 rounded px-1 py-0.5"
            style={{ paddingLeft: `${level * 16}px` }}
          >
            <span className="text-slate-500 mr-2 opacity-50">+-</span>
            <span className={`mr-2 ${node.forensic_flags?.includes('MALWARE_SIGNATURE') ? 'text-red-400 font-bold' : 'text-cyan-300'}`}>
              {node.name}
            </span>
            <span className="text-slate-600 text-[10px] mr-2">({node.pid})</span>
            {node.forensic_flags && node.forensic_flags.length > 0 && (
              <span className="text-[10px] bg-red-900/50 text-red-200 px-1 rounded border border-red-800">
                {node.forensic_flags[0]}
              </span>
            )}
          </div>
          {node.children && <RecursiveProcessTree nodes={node.children} level={level + 1} />}
        </div>
      ))}
    </div>
  );
}
