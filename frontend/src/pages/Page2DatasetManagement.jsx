import React, { useEffect, useMemo, useState } from 'react';
import {
  Upload,
  FileText,
  Trash2,
  Download,
  BarChart3,
  Zap,
  Activity,
  TrendingUp,
  PieChart,
  CheckCircle,
  Lock,
  Shield,
  AlertTriangle,
  Loader2
} from 'lucide-react';
import axios from 'axios';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  BarElement,
  PointElement,
  LineElement,
  ArcElement,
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
  Tooltip,
  Legend
);

const API_BASE = 'http://localhost:5006/api';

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

const mapSeverityToLevel = (sev) => {
  const s = String(sev || '').toLowerCase();
  if (s === 'critical') return 'Critical';
  if (s === 'high' || s === 'error') return 'Error';
  if (s === 'warning' || s === 'medium') return 'Warning';
  return 'Information';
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

const getTimelineLine = (rows) => {
  const buckets = {};
  (rows || []).forEach((r) => {
    const d = toLocalDayBucket(r.Timestamp);
    if (!d) return;
    buckets[d] = (buckets[d] || 0) + 1;
  });
  const labels = Object.keys(buckets).sort();
  const data = labels.map((l) => buckets[l]);
  if (labels.length === 0) {
    return {
      labels: ['No data'],
      datasets: [{ label: 'Events', data: [0], borderColor: '#0ea5e9', backgroundColor: '#0ea5e920', fill: true, tension: 0.3 }]
    };
  }
  return {
    labels,
    datasets: [{ label: 'Events', data, borderColor: '#0ea5e9', backgroundColor: '#0ea5e940', fill: true, tension: 0.3 }]
  };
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
  if (labels.length === 0) {
    return { labels: ['No data'], datasets: [{ label: 'Count', data: [0], backgroundColor: ['#e2e8f0'] }] };
  }
  const colors = labels.map((_, i) => `hsl(${200 + (i / labels.length) * 100}, 70%, 50%)`);
  return { labels, datasets: [{ label: 'Count', data, backgroundColor: colors }] };
};

const getSourcePie = (rows) => {
  const counts = {};
  (rows || []).forEach((r) => {
    const source = String(r.Source || 'Unknown');
    counts[source] = (counts[source] || 0) + 1;
  });
  const labels = Object.keys(counts);
  const data = labels.map((l) => counts[l]);
  if (labels.length === 0) return { labels: ['No scraped data'], datasets: [{ data: [0], backgroundColor: ['#94a3b8'] }] };
  const palette = ['#0ea5e9', '#8b5cf6', '#f97316', '#ef4444', '#22c55e', '#ec4899', '#14b8a6'];
  return { labels, datasets: [{ data, backgroundColor: labels.map((_, i) => palette[i % palette.length]) }] };
};

const getSeverityBar = (rows) => {
  const order = ['Critical', 'Error', 'Warning', 'Information'];
  const counts = { Critical: 0, Error: 0, Warning: 0, Information: 0 };
  (rows || []).forEach((r) => {
    const level = mapSeverityToLevel(r.Level);
    counts[level] += 1;
  });
  return {
    labels: order,
    datasets: [{ label: 'Count', data: order.map((k) => counts[k]), backgroundColor: ['#ef4444', '#f87171', '#f59e0b', '#22c55e'] }]
  };
};

const getNetworkPie = (rows) => {
  if (!rows || rows.length === 0) {
    return { labels: ['No scraped data'], datasets: [{ data: [0], backgroundColor: ['#94a3b8'] }] };
  }
  const counts = {};
  rows.forEach((row) => {
    const key = row.Protocol || 'Unknown';
    counts[key] = (counts[key] || 0) + 1;
  });
  const labels = Object.keys(counts);
  const data = labels.map((label) => counts[label]);
  const palette = ['#22d3ee', '#f97316', '#a855f7', '#34d399', '#f43f5e'];
  const colors = labels.map((_, i) => palette[i % palette.length]);
  return { labels, datasets: [{ data, backgroundColor: colors }] };
};

const getAuthTimeline = (rows) => {
  const buckets = {};
  (rows || []).forEach((r) => {
    const d = toLocalMinuteBucket(r.Timestamp);
    if (!d) return;
    buckets[d] = (buckets[d] || 0) + 1;
  });
  const labels = Object.keys(buckets).sort();
  const data = labels.map((l) => buckets[l]);
  if (labels.length === 0) {
    return {
      labels: ['No data'],
      datasets: [{ label: 'Login events', data: [0], borderColor: '#8b5cf6', backgroundColor: '#8b5cf620', fill: true, tension: 0.3 }]
    };
  }
  return {
    labels,
    datasets: [{ label: 'Login events', data, borderColor: '#8b5cf6', backgroundColor: '#8b5cf640', fill: true, tension: 0.3 }]
  };
};

const getLevelBadgeClass = (levelRaw) => {
  const level = mapSeverityToLevel(levelRaw);
  if (level === 'Critical') return 'bg-red-500/20 text-red-400 border border-red-500/30';
  if (level === 'Error') return 'bg-orange-500/20 text-orange-400 border border-orange-500/30';
  if (level === 'Warning') return 'bg-yellow-500/20 text-yellow-400 border border-yellow-500/30';
  return 'bg-green-500/20 text-green-400 border border-green-500/30';
};

export default function Page2DatasetManagement() {
  const [datasets, setDatasets] = useState([]);
  const [loadingDatasets, setLoadingDatasets] = useState(false);
  const [lockerError, setLockerError] = useState('');
  const [activeDatasetAction, setActiveDatasetAction] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [uploadedFile, setUploadedFile] = useState(null);
  const [analyzeInProgress, setAnalyzeInProgress] = useState(false);
  const [analysisResults, setAnalysisResults] = useState(null);
  const [liveView, setLiveView] = useState(null);
  const [liveLoading, setLiveLoading] = useState(false);
  const [liveError, setLiveError] = useState('');
  const [activeLiveTab, setActiveLiveTab] = useState('events');
  const [liveRowsToShow, setLiveRowsToShow] = useState(100);

  const fetchDatasets = async () => {
    setLoadingDatasets(true);
    setLockerError('');
    try {
      const response = await axios.get(`${API_BASE}/dataset/list`);
      const rows = Array.isArray(response.data?.entries)
        ? response.data.entries
        : (Array.isArray(response.data?.datasets) ? response.data.datasets.map((name) => ({ filename: name })) : []);
      setDatasets(rows);
    } catch (error) {
      console.error('Dataset list failed:', error);
      setLockerError('Failed to load evidence locker records');
      setDatasets([]);
    } finally {
      setLoadingDatasets(false);
    }
  };

  const loadDatasetLiveView = async (datasetName) => {
    const cleanName = String(datasetName || '').trim();
    if (!cleanName) return;
    setLiveLoading(true);
    setLiveError('');
    try {
      const response = await axios.get(`${API_BASE}/dataset/live-view`, {
        params: { dataset_name: cleanName, max_rows: 5000 }
      });
      setLiveView(response.data);
      setActiveLiveTab('events');
      setLiveRowsToShow(100);
    } catch (error) {
      console.error('Dataset live view failed:', error);
      setLiveView(null);
      setLiveError(error.response?.data?.detail || 'Failed to load dataset in live view format');
    } finally {
      setLiveLoading(false);
    }
  };

  useEffect(() => {
    fetchDatasets();
  }, []);

  const handleFileUpload = async (e) => {
    const file = e.target.files[0];
    if (!file) return;

    setUploading(true);
    setUploadProgress(0);
    const formData = new FormData();
    formData.append('file', file);
    formData.append('dataset_name', file.name);

    try {
      const response = await axios.post(`${API_BASE}/dataset/upload`, formData, {
        onUploadProgress: (progressEvent) => {
          const total = progressEvent.total || 1;
          const percent = Math.round((progressEvent.loaded * 100) / total);
          setUploadProgress(percent);
        }
      });

      setUploadedFile({
        name: response.data.filename,
        size: response.data.size_bytes,
        hash: response.data.hash,
        timestamp: response.data.timestamp
      });

      if (String(response.data.filename || '').toLowerCase().endsWith('.csv')) {
        await loadDatasetLiveView(response.data.filename);
      } else {
        setLiveView(null);
        setLiveError('Live replay is available for CSV datasets only.');
      }

      await fetchDatasets();
      setUploadProgress(0);
    } catch (error) {
      console.error('Upload failed:', error);
      alert('File upload failed');
    } finally {
      setUploading(false);
    }
  };

  const handleAIAnalysis = async () => {
    if (!uploadedFile?.name) {
      alert('Please upload or open a dataset first');
      return;
    }

    setAnalyzeInProgress(true);
    try {
      const response = await axios.post(`${API_BASE}/analysis/run`, null, {
        params: { dataset_name: uploadedFile.name }
      });
      setAnalysisResults(response.data);
    } catch (error) {
      console.error('Analysis failed:', error);
      alert('AI Analysis failed');
    } finally {
      setAnalyzeInProgress(false);
    }
  };

  const handleDownloadDataset = async (dataset) => {
    const fileName = String(dataset?.filename || dataset?.name || '').trim();
    if (!fileName) return;
    setActiveDatasetAction(`download:${fileName}`);
    try {
      const response = await axios.get(
        `${API_BASE}/dataset/download/${encodeURIComponent(fileName)}`,
        { responseType: 'blob' }
      );
      const blob = new Blob([response.data]);
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', fileName);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
      await fetchDatasets();
    } catch (error) {
      console.error('Download failed:', error);
      alert('Failed to download evidence file');
    } finally {
      setActiveDatasetAction(null);
    }
  };

  const handleDeleteDataset = async (dataset) => {
    const fileName = String(dataset?.filename || dataset?.name || '').trim();
    if (!fileName) return;
    const confirmed = window.confirm(`Delete evidence file "${fileName}"? This cannot be undone.`);
    if (!confirmed) return;

    setActiveDatasetAction(`delete:${fileName}`);
    try {
      await axios.delete(`${API_BASE}/dataset/${encodeURIComponent(fileName)}`);
      if (uploadedFile?.name === fileName) setUploadedFile(null);
      if (String(liveView?.dataset_name || '') === fileName) setLiveView(null);
      await fetchDatasets();
    } catch (error) {
      console.error('Delete failed:', error);
      alert('Failed to delete evidence file');
    } finally {
      setActiveDatasetAction(null);
    }
  };

  const handleOpenDataset = async (dataset) => {
    const fileName = String(dataset?.filename || dataset?.name || '').trim();
    if (!fileName) return;
    setUploadedFile({
      name: fileName,
      size: Number(dataset?.size_bytes || dataset?.size || 0),
      hash: String(dataset?.hash || ''),
      timestamp: String(dataset?.timestamp || dataset?.created_at || '')
    });
    if (fileName.toLowerCase().endsWith('.csv')) {
      await loadDatasetLiveView(fileName);
    } else {
      setLiveView(null);
      setLiveError('Live replay is available for CSV datasets only.');
    }
  };

  const eventRows = (Array.isArray(liveView?.data?.events) ? liveView.data.events : []).map((row) => ({
    ...row,
    EventID: normalizeEventId(row?.EventID ?? row?.event_id, '1000'),
    Timestamp: row?.Timestamp || row?.timestamp || null,
    Source: row?.Source || row?.source || 'Unknown',
    Level: mapSeverityToLevel(row?.Level || row?.level || row?.forensic_significance?.severity),
    Computer: row?.Computer || row?.computer || 'LOCAL',
    UserSID: row?.UserSID || row?.user_sid || '',
  })).filter((row) => row.Timestamp);
  const processRows = Array.isArray(liveView?.data?.processes) ? liveView.data.processes : [];
  const networkRows = (Array.isArray(liveView?.data?.network) ? liveView.data.network : []).map((row) => ({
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
  const registryRows = Array.isArray(liveView?.data?.registry) ? liveView.data.registry : [];
  const fileRows = (Array.isArray(liveView?.data?.files) ? liveView.data.files : []).map((row) => ({
    ...row,
    run_count: normalizeRunCount(row),
  }));
  const authRows = mergeAuthRows(Array.isArray(liveView?.data?.auth) ? liveView.data.auth : [], eventRows);
  const mockAuthRows = [
    { User: 'LAB\\Analyst', LogonType: 'Interactive', Status: 'Success', Timestamp: new Date().toISOString() },
    { User: 'LAB\\Guest', LogonType: 'Remote', Status: 'Failure', Timestamp: new Date(Date.now() - 300000).toISOString() },
  ];
  const systemRows = Array.isArray(liveView?.data?.system) ? liveView.data.system : [];
  const scraperLogRows = Array.isArray(liveView?.data?.scraper_logs) ? liveView.data.scraper_logs : [];
  const forensicImageRows = Array.isArray(liveView?.data?.forensic_images) ? liveView.data.forensic_images : [];
  const liveSummary = liveView?.summary || {};

  const hasLiveData = [
    eventRows,
    processRows,
    networkRows,
    registryRows,
    fileRows,
    authRows,
    systemRows,
    scraperLogRows,
    forensicImageRows
  ].some((rows) => Array.isArray(rows) && rows.length > 0);

  const integrityScore = useMemo(() => {
    if (!hasLiveData) return 0;
    if (systemRows.length > 0) {
      const levelPenalty = systemRows.reduce((sum, row) => {
        const sev = String(row.Severity || '').toLowerCase();
        if (sev === 'critical') return sum + 10;
        if (sev === 'high' || sev === 'error') return sum + 6;
        if (sev === 'medium' || sev === 'warning') return sum + 3;
        return sum + 1;
      }, 0);
      return Math.max(0, Math.min(100, 100 - Math.round(levelPenalty / 3)));
    }
    const weights = { Critical: 8, Error: 5, Warning: 3, Information: 1 };
    const penalty = eventRows.reduce((sum, row) => sum + (weights[mapSeverityToLevel(row.Level)] || 1), 0);
    return Math.max(0, Math.min(100, Math.round(100 - penalty / 6)));
  }, [hasLiveData, systemRows, eventRows]);

  const timelineData = useMemo(() => getTimelineLine(eventRows), [eventRows]);
  const eventIdData = useMemo(() => getEventIDBar(eventRows), [eventRows]);
  const sourceData = useMemo(() => getSourcePie(eventRows), [eventRows]);
  const severityData = useMemo(() => getSeverityBar(eventRows), [eventRows]);
  const networkData = useMemo(() => getNetworkPie(networkRows), [networkRows]);
  const authTimelineData = useMemo(() => getAuthTimeline(authRows), [authRows]);

  const tabs = [
    { id: 'events', label: 'Events', icon: Activity, count: eventRows.length },
    { id: 'processes', label: 'Processes', icon: TrendingUp, count: processRows.length },
    { id: 'network', label: 'Network', icon: PieChart, count: networkRows.length },
    { id: 'files', label: 'Files', icon: CheckCircle, count: fileRows.length },
    { id: 'registry', label: 'Registry', icon: Lock, count: registryRows.length },
    { id: 'auth', label: 'Auth', icon: Shield, count: authRows.length },
    { id: 'system', label: 'System', icon: AlertTriangle, count: systemRows.length },
    { id: 'scraper_logs', label: 'Scraper Logs', icon: BarChart3, count: scraperLogRows.length },
  ];

  const activeRowCountMap = {
    events: eventRows.length,
    processes: processRows.length,
    network: networkRows.length,
    files: fileRows.length,
    registry: registryRows.length,
    auth: authRows.length,
    system: systemRows.length,
    scraper_logs: scraperLogRows.length,
  };

  const attackStoryline = analysisResults?.attack_storyline || {};
  const storylineStages = Array.isArray(attackStoryline?.stages) ? attackStoryline.stages : [];
  const mitreCoverage = analysisResults?.mitre_coverage || {};
  const mitreTechniques = Array.isArray(mitreCoverage?.techniques) ? mitreCoverage.techniques : [];
  const iocWatchlist = Array.isArray(analysisResults?.ioc_watchlist) ? analysisResults.ioc_watchlist : [];
  const responsePlaybook = Array.isArray(analysisResults?.response_playbook) ? analysisResults.response_playbook : [];
  const triageQueue = Array.isArray(analysisResults?.triage_queue) ? analysisResults.triage_queue : [];
  const aiInsights = (analysisResults && typeof analysisResults.ai_insights === 'object') ? analysisResults.ai_insights : {};
  const aiModelMode = String(aiInsights?.model_mode || '').trim().toLowerCase();
  const aiModelsUsed = (aiInsights && typeof aiInsights.models_used === 'object') ? aiInsights.models_used : {};
  const aiModelLabel = aiModelMode
    ? `LLM Mode: ${aiModelMode}${aiModelsUsed?.online ? ' (OpenRouter active)' : ''}`
    : (aiModelsUsed?.online ? 'LLM Mode: OpenRouter active' : 'LLM Mode: rules + model fallback');

  const aiRiskGaugeData = useMemo(() => {
    const risk = Math.max(0, Math.min(100, Number(analysisResults?.risk_score || 0)));
    return {
      labels: ['Compromise Risk', 'Residual Margin'],
      datasets: [
        {
          data: [risk, Math.max(0, 100 - risk)],
          backgroundColor: ['#ef4444', '#cbd5e1'],
          borderWidth: 1,
          borderColor: '#ffffff'
        }
      ]
    };
  }, [analysisResults]);

  const aiSeverityStackData = useMemo(() => {
    const labels = ['Critical', 'High', 'Medium', 'Low'];
    const keys = ['critical', 'high', 'medium', 'low'];
    const anomaly = analysisResults?.anomaly_severity_breakdown || {};
    const sequence = analysisResults?.sequence_severity_breakdown || {};
    const threat = analysisResults?.threat_severity_breakdown || {};
    return {
      labels,
      datasets: [
        {
          label: 'Anomaly',
          data: keys.map((key) => Number(anomaly?.[key] || 0)),
          backgroundColor: '#0ea5e9'
        },
        {
          label: 'Sequence',
          data: keys.map((key) => Number(sequence?.[key] || 0)),
          backgroundColor: '#14b8a6'
        },
        {
          label: 'Threat',
          data: keys.map((key) => Number(threat?.[key] || 0)),
          backgroundColor: '#f97316'
        }
      ]
    };
  }, [analysisResults]);

  const aiMitreChartData = useMemo(() => {
    const top = mitreTechniques.slice(0, 8);
    const labels = top.map((row) => `${row.technique || 'T-UNK'} (${row.tactic || 'Other'})`);
    const values = top.map((row) => Number(row.count || 0));
    if (!labels.length) {
      return { labels: ['No mapped techniques'], datasets: [{ label: 'Count', data: [0], backgroundColor: ['#94a3b8'] }] };
    }
    return {
      labels,
      datasets: [
        {
          label: 'Detections',
          data: values,
          backgroundColor: labels.map((_, idx) => `hsl(${195 + idx * 17}, 70%, 50%)`)
        }
      ]
    };
  }, [mitreTechniques]);

  const aiIocTypeData = useMemo(() => {
    const counts = {};
    iocWatchlist.forEach((ioc) => {
      const key = String(ioc?.ioc_type || 'unknown');
      counts[key] = (counts[key] || 0) + 1;
    });
    const labels = Object.keys(counts);
    if (!labels.length) {
      return { labels: ['No IOCs'], datasets: [{ data: [0], backgroundColor: ['#94a3b8'] }] };
    }
    const palette = ['#ef4444', '#f97316', '#eab308', '#22c55e', '#0ea5e9', '#8b5cf6'];
    return {
      labels,
      datasets: [{ data: labels.map((label) => counts[label]), backgroundColor: labels.map((_, idx) => palette[idx % palette.length]) }]
    };
  }, [iocWatchlist]);

  const aiTriageData = useMemo(() => {
    const buckets = { critical: 0, high: 0, medium: 0, low: 0 };
    triageQueue.forEach((row) => {
      const sev = String(row?.severity || '').toLowerCase();
      if (sev in buckets) buckets[sev] += 1;
      else buckets.low += 1;
    });
    return {
      labels: ['Critical', 'High', 'Medium', 'Low'],
      datasets: [
        {
          label: 'Queue Items',
          data: [buckets.critical, buckets.high, buckets.medium, buckets.low],
          backgroundColor: ['#dc2626', '#f97316', '#eab308', '#22c55e']
        }
      ]
    };
  }, [triageQueue]);

  const stackedChartOptions = useMemo(() => ({
    ...chartOptions,
    scales: {
      ...chartOptions.scales,
      x: { ...(chartOptions.scales?.x || {}), stacked: true },
      y: { ...(chartOptions.scales?.y || {}), stacked: true, beginAtZero: true }
    }
  }), []);

  return (
    <div className="space-y-8">
      <div className="glass-card rounded-2xl p-8 border border-slate-200">
        <h2 className="text-xl font-semibold mb-4 flex items-center text-slate-800">
          <Upload className="h-5 w-5 mr-2 text-cyan-600" />
          Upload Dataset
        </h2>

        <div className="border-2 border-dashed border-sky-200 rounded-xl p-8 text-center hover:border-sky-300 transition cursor-pointer bg-slate-50">
          <input
            type="file"
            onChange={handleFileUpload}
            disabled={uploading}
            className="hidden"
            id="file-upload"
            accept=".csv,.json,.evtx,.xlsx"
          />
          <label htmlFor="file-upload" className="cursor-pointer">
            <Upload className="h-12 w-12 mx-auto text-sky-500 mb-2" />
            <p className="text-slate-700">Drag and drop your dataset here</p>
            <p className="text-slate-500 text-sm">or click to browse</p>
            <p className="text-slate-400 text-xs mt-2">Supported: CSV, JSON, EVTX, XLSX</p>
          </label>
        </div>

        {uploadProgress > 0 && (
          <div className="mt-4">
            <div className="w-full bg-slate-200 rounded-full h-2 overflow-hidden">
              <div
                className="bg-sky-500 h-2 rounded-full transition"
                style={{ width: `${uploadProgress}%` }}
              ></div>
            </div>
            <p className="text-xs text-sky-600 mt-2">{uploadProgress}%</p>
          </div>
        )}
      </div>

      {uploadedFile && (
        <div className="glass-card rounded-2xl p-6 border border-slate-200">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                <FileText className="h-4 w-4 mr-2 text-cyan-600" />
                Active Dataset: {uploadedFile.name}
              </h3>
              <p className="text-sm text-slate-500 mt-1">
                {(Number(uploadedFile.size || 0) / 1024).toFixed(2)} KB
                {uploadedFile.timestamp ? ` | ${formatTimestamp(uploadedFile.timestamp)}` : ''}
              </p>
              <p className="text-xs text-slate-500 font-mono mt-1">
                SHA-256: {uploadedFile.hash ? `${uploadedFile.hash.substring(0, 24)}...` : 'n/a'}
              </p>
            </div>
            <button
              onClick={handleAIAnalysis}
              disabled={analyzeInProgress}
              className={`px-5 py-3 rounded-xl font-semibold flex items-center space-x-2 transition ${analyzeInProgress
                  ? 'bg-slate-200 cursor-not-allowed text-slate-500'
                  : 'bg-gradient-to-r from-purple-600 to-cyan-600 hover:from-purple-500 hover:to-cyan-500 text-white'
                }`}
            >
              {analyzeInProgress ? <Loader2 className="h-5 w-5 animate-spin" /> : <Zap className="h-5 w-5" />}
              <span>{analyzeInProgress ? 'Running AI Analysis...' : 'Run AI Analysis'}</span>
            </button>
          </div>
        </div>
      )}

      {liveLoading && (
        <div className="glass-panel border border-slate-200 rounded-xl p-8 text-center">
          <Loader2 className="h-12 w-12 text-sky-500 mx-auto mb-4 animate-spin" />
          <p className="text-slate-700 font-medium">Building live replay from uploaded dataset...</p>
          <p className="text-slate-500 text-sm mt-1">Transforming rows into events, processes, network, registry, files, auth, and system views</p>
        </div>
      )}

      {liveError ? (
        <div className="glass-panel border border-red-200 bg-red-50 rounded-xl p-4 text-red-700 text-sm">
          {liveError}
        </div>
      ) : null}

      {liveView && !liveLoading && (
        <>
          <div className="glass-card rounded-2xl p-6 border border-slate-200">
            <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
              <div>
                <h2 className="text-2xl font-bold text-slate-800 mb-2">Dataset Live Replay</h2>
                <p className="text-slate-400">Evidence Locker dataset rendered with the Live Sentinel wireframe</p>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <div className="px-3 py-1.5 rounded-full text-xs font-semibold border bg-emerald-500/20 border-emerald-400/40 text-emerald-500">
                  CSV Parsed {liveSummary?.raw_rows || 0} rows
                </div>
                <div className="px-3 py-1.5 rounded-full text-xs font-semibold border bg-cyan-500/20 border-cyan-400/40 text-cyan-500">
                  Integrity {hasLiveData ? `${integrityScore}%` : 'N/A'}
                </div>
                <div className="px-3 py-1.5 rounded-full text-xs font-semibold border bg-amber-500/20 border-amber-400/40 text-amber-600">
                  Latest {liveSummary?.latest_timestamp ? formatTimestamp(liveSummary.latest_timestamp) : 'N/A'}
                </div>
              </div>
            </div>

            <div className="mt-4 grid grid-cols-1 lg:grid-cols-2 gap-3">
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                <div className="flex items-center justify-between">
                  <p className="text-xs uppercase tracking-wide text-cyan-700">Historical Artifacts Status</p>
                  <span className="text-xs text-slate-400">Dataset: {liveView?.dataset_name || 'N/A'}</span>
                </div>
                <div className="mt-2 grid grid-cols-3 gap-2 text-xs">
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">Events</p>
                    <p className="text-cyan-700 font-semibold">{eventRows.length}</p>
                  </div>
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">Processes</p>
                    <p className="text-slate-700 font-semibold">{processRows.length}</p>
                  </div>
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">Network</p>
                    <p className="text-slate-700 font-semibold">{networkRows.length}</p>
                  </div>
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">Registry</p>
                    <p className="text-slate-700 font-semibold">{registryRows.length}</p>
                  </div>
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">Files</p>
                    <p className="text-slate-700 font-semibold">{fileRows.length}</p>
                  </div>
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">System</p>
                    <p className="text-slate-700 font-semibold">{systemRows.length}</p>
                  </div>
                </div>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                <div className="flex items-center justify-between">
                  <p className="text-xs uppercase tracking-wide text-cyan-700">Forensic Image Analysis Status</p>
                  <span className="text-xs text-slate-400">Rows: {forensicImageRows.length}</span>
                </div>
                <div className="mt-2 grid grid-cols-3 gap-2 text-xs">
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">Images</p>
                    <p className="text-slate-700 font-semibold">{liveSummary?.forensic_images?.images || 0}</p>
                  </div>
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">Recovered</p>
                    <p className="text-slate-700 font-semibold">{liveSummary?.forensic_images?.recovered || 0}</p>
                  </div>
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">Deleted</p>
                    <p className="text-slate-700 font-semibold">{liveSummary?.forensic_images?.deleted || 0}</p>
                  </div>
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">Event Logs</p>
                    <p className="text-slate-700 font-semibold">{liveSummary?.forensic_images?.event_logs || 0}</p>
                  </div>
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">Reg Hives</p>
                    <p className="text-slate-700 font-semibold">{liveSummary?.forensic_images?.registry_hives || 0}</p>
                  </div>
                  <div className="rounded-lg bg-slate-100 p-2">
                    <p className="text-slate-400">Scraper Logs</p>
                    <p className="text-slate-700 font-semibold">{scraperLogRows.length}</p>
                  </div>
                </div>
                {forensicImageRows.length === 0 ? (
                  <p className="mt-2 text-xs text-amber-500">No forensic image analysis records found in this dataset</p>
                ) : null}
              </div>
            </div>
          </div>

          {hasLiveData ? (
            <>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
                  <div className="flex items-center justify-between mb-4">
                    <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                      <span className="w-2 h-2 bg-cyan-400 rounded-full mr-2 animate-pulse"></span>
                      Event Timeline
                    </h3>
                  </div>
                  <div style={{ height: 200 }}>
                    <Line data={timelineData} options={chartOptions} />
                  </div>
                </div>

                <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
                  <div className="flex items-center justify-between mb-4">
                    <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                      <span className="w-2 h-2 bg-sky-500 rounded-full mr-2"></span>
                      Event ID Distribution
                    </h3>
                  </div>
                  <div style={{ height: 200 }}>
                    <Bar data={eventIdData} options={chartOptions} />
                  </div>
                </div>

                <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
                  <div className="flex items-center justify-between mb-4">
                    <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                      <span className="w-2 h-2 bg-emerald-500 rounded-full mr-2"></span>
                      Event Sources
                    </h3>
                  </div>
                  <div style={{ height: 200 }}>
                    <Doughnut data={sourceData} options={pieChartOptions} />
                  </div>
                </div>

                <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
                  <div className="flex items-center justify-between mb-4">
                    <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                      <span className="w-2 h-2 bg-amber-500 rounded-full mr-2"></span>
                      Severity Level
                    </h3>
                  </div>
                  <div style={{ height: 200 }}>
                    <Bar data={severityData} options={chartOptions} />
                  </div>
                </div>

                <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
                  <div className="flex items-center justify-between mb-4">
                    <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                      <span className="w-2 h-2 bg-orange-500 rounded-full mr-2"></span>
                      Network Activity
                    </h3>
                  </div>
                  <div style={{ height: 200 }}>
                    <Pie data={networkData} options={pieChartOptions} />
                  </div>
                </div>

                <div className="glass-panel rounded-2xl p-6 border border-slate-200 hover:border-blue-300 transition-all duration-300">
                  <div className="flex items-center justify-between mb-4">
                    <h3 className="text-lg font-semibold text-slate-800 flex items-center">
                      <span className="w-2 h-2 bg-yellow-400 rounded-full mr-2 animate-pulse"></span>
                      Auth Timeline
                    </h3>
                  </div>
                  <div style={{ height: 200 }}>
                    <Line data={authTimelineData} options={chartOptions} />
                  </div>
                </div>
              </div>

              <div className="glass-panel rounded-2xl border border-slate-200 overflow-hidden">
                <div className="p-4 border-b border-slate-200 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                  <h3 className="text-lg font-semibold text-slate-800">Data Explorer</h3>
                  <div className="flex flex-wrap gap-2">
                    {tabs.map((tab) => {
                      const Icon = tab.icon;
                      const active = activeLiveTab === tab.id;
                      return (
                        <button
                          key={tab.id}
                          onClick={() => setActiveLiveTab(tab.id)}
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
                  {activeLiveTab === 'events' && (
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
                        {eventRows.length === 0 ? (
                          <tr><td colSpan="5" className="p-8 text-center text-slate-500">No event rows in this dataset.</td></tr>
                        ) : eventRows.slice(0, liveRowsToShow).map((row, index) => (
                          <tr key={index} className="hover:bg-slate-50 transition-colors">
                            <td className="p-3 text-sm font-mono text-sky-600">{row.EventID || '—'}</td>
                            <td className="p-3 text-sm text-slate-700">{formatTimestamp(row.Timestamp)}</td>
                            <td className="p-3 text-sm text-slate-700">{row.Source || '—'}</td>
                            <td className="p-3">
                              <span className={`px-2 py-1 rounded-full text-xs font-medium ${getLevelBadgeClass(row.Level)}`}>
                                {mapSeverityToLevel(row.Level)}
                              </span>
                            </td>
                            <td className="p-3 text-sm text-slate-600">{row.Computer || '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}

                  {activeLiveTab === 'processes' && (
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
                          <tr><td colSpan="5" className="p-8 text-center text-slate-500">No process rows in this dataset.</td></tr>
                        ) : processRows.slice(0, liveRowsToShow).map((row, index) => (
                          <tr key={index} className="hover:bg-slate-50 transition-colors">
                            <td className="p-3 text-sm font-mono text-sky-600">{row.pid ?? '—'}</td>
                            <td className="p-3 text-sm text-slate-700 font-medium">{row.name || '—'}</td>
                            <td className="p-3 text-sm text-slate-400">{row.ppid ?? '—'}</td>
                            <td className="p-3 text-sm text-slate-600 truncate max-w-[200px]" title={row.exe}>{row.exe || '—'}</td>
                            <td className="p-3 text-sm text-slate-500">
                              {Array.isArray(row.forensic_flags) && row.forensic_flags.length > 0
                                ? row.forensic_flags.join(', ')
                                : (Array.isArray(row.context_flags) && row.context_flags.length > 0
                                  ? row.context_flags.join(', ')
                                  : 'CLEAN')}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}

                  {activeLiveTab === 'network' && (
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
                          <tr><td colSpan="5" className="p-8 text-center text-slate-500">No network rows in this dataset.</td></tr>
                        ) : networkRows.slice(0, liveRowsToShow).map((row, index) => (
                          <tr key={index} className="hover:bg-slate-50 transition-colors">
                            <td className="p-3 text-sm text-slate-700 font-mono">{row.RemoteIP || '—'}</td>
                            <td className="p-3 text-sm text-slate-600">{row.RemotePort ?? '—'}</td>
                            <td className="p-3 text-sm text-slate-700">{row.Protocol || '—'}</td>
                            <td className="p-3 text-sm text-slate-400">{`${Math.round((row.BytesSent || 0) / 1024)} KB`}</td>
                            <td className="p-3 text-sm text-slate-500">
                              {Array.isArray(row.forensic_flags) && row.forensic_flags.length > 0
                                ? row.forensic_flags.join(', ')
                                : (Array.isArray(row.context_flags) && row.context_flags.length > 0
                                  ? row.context_flags.join(', ')
                                  : 'CLEAN')}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}

                  {activeLiveTab === 'files' && (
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
                          <tr><td colSpan="4" className="p-8 text-center text-slate-500">No file rows in this dataset.</td></tr>
                        ) : fileRows.slice(0, liveRowsToShow).map((row, index) => (
                          <tr key={index} className="hover:bg-slate-50 transition-colors">
                            <td className="p-3 text-sm text-slate-700 truncate max-w-[300px]" title={row.FilePath}>{row.FilePath || '—'}</td>
                            <td className="p-3 text-sm text-slate-700">{row.Operation || '—'}</td>
                            <td className="p-3 text-sm text-slate-400">{row.Size != null ? `${Math.round((row.Size || 0) / 1024)} KB` : '—'}</td>
                            <td className="p-3 text-sm text-slate-500">{row.run_count ?? '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}

                  {activeLiveTab === 'registry' && (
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
                          <tr><td colSpan="3" className="p-8 text-center text-slate-500">No registry rows in this dataset.</td></tr>
                        ) : registryRows.slice(0, liveRowsToShow).map((row, index) => (
                          <tr key={index} className="hover:bg-slate-50 transition-colors">
                            <td className="p-3 text-sm text-slate-700 font-mono truncate max-w-[250px]" title={row.KeyPath}>{row.KeyPath || '—'}</td>
                            <td className="p-3 text-sm text-slate-600">{row.ValueName || '—'}</td>
                            <td className="p-3 text-sm text-slate-500 truncate max-w-[250px]" title={row.Data}>{row.Data || '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}

                  {activeLiveTab === 'auth' && (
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
                        {(authRows.length === 0 ? mockAuthRows : authRows).slice(0, liveRowsToShow).map((row, index) => (
                          <tr key={index} className="hover:bg-slate-50 transition-colors">
                            <td className="p-3 text-sm text-slate-700 font-mono truncate max-w-[180px]" title={row.User}>{row.User || '—'}</td>
                            <td className="p-3 text-sm text-slate-700">{row.LogonType || '—'}</td>
                            <td className="p-3 text-sm">
                              <span className={`px-2 py-1 rounded-full text-xs font-medium ${String(row.Status || '').toLowerCase() === 'failure' ? 'bg-red-500/20 text-red-400' : 'bg-green-500/20 text-green-400'}`}>
                                {row.Status || 'Unknown'}
                              </span>
                            </td>
                            <td className="p-3 text-sm text-slate-500">{row.Timestamp ? formatTimestamp(row.Timestamp) : '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}

                  {activeLiveTab === 'system' && (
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
                          <tr><td colSpan="4" className="p-8 text-center text-slate-500">No system rows in this dataset.</td></tr>
                        ) : systemRows.slice(0, liveRowsToShow).map((row, index) => (
                          <tr key={index} className="hover:bg-slate-50 transition-colors">
                            <td className="p-3 text-sm text-slate-700">{row.Type || '—'}</td>
                            <td className="p-3 text-sm text-slate-700">{row.Action || '—'}</td>
                            <td className="p-3 text-sm text-slate-500 truncate max-w-[250px]" title={row.Detail}>{row.Detail || '—'}</td>
                            <td className="p-3 text-sm text-slate-500">{row.Timestamp ? formatTimestamp(row.Timestamp) : '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}

                  {activeLiveTab === 'scraper_logs' && (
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
                          <tr><td colSpan="5" className="p-8 text-center text-slate-500">No scraper log rows in this dataset.</td></tr>
                        ) : scraperLogRows.slice(0, liveRowsToShow).map((row, index) => (
                          <tr key={index} className="hover:bg-slate-50 transition-colors">
                            <td className="p-3 text-sm text-slate-600">{row.ts ? formatTimestamp(row.ts) : '—'}</td>
                            <td className="p-3 text-sm text-slate-700">{row.module || 'scraper'}</td>
                            <td className="p-3 text-sm">
                              <span className={`px-2 py-1 rounded-full text-xs font-medium ${String(row.level || '').toLowerCase() === 'warning'
                                  ? 'bg-amber-500/20 text-amber-500'
                                  : String(row.level || '').toLowerCase() === 'error'
                                    ? 'bg-red-500/20 text-red-500'
                                    : 'bg-slate-500/20 text-slate-600'
                                }`}>
                                {String(row.level || 'info').toUpperCase()}
                              </span>
                            </td>
                            <td className="p-3 text-sm text-slate-700 max-w-[420px] truncate" title={row.message}>{row.message || '—'}</td>
                            <td className="p-3 text-sm text-slate-500 font-mono">{row.evidence_ref || '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>

                {activeRowCountMap[activeLiveTab] > liveRowsToShow && (
                  <div className="p-4 border-t border-slate-200">
                    <button
                      onClick={() => setLiveRowsToShow((prev) => prev + 50)}
                      className="text-sm text-sky-600 hover:text-sky-700 transition-colors font-medium"
                    >
                      Load more...
                    </button>
                  </div>
                )}
              </div>
            </>
          ) : (
            <div className="glass-panel border border-slate-200 rounded-xl p-8 text-center">
              <div className="w-16 h-16 rounded-2xl bg-sky-100 flex items-center justify-center mx-auto mb-4">
                <Activity className="h-8 w-8 text-sky-500" />
              </div>
              <p className="text-slate-700 font-semibold text-lg">No replayable rows found</p>
              <p className="text-slate-500 mt-2 max-w-md mx-auto">This dataset did not contain supported Live Sentinel columns.</p>
            </div>
          )}
        </>
      )}

      {analysisResults && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="bg-gradient-to-br from-red-900/60 to-red-800/40 rounded-xl p-6 border border-red-500/30">
              <p className="text-red-300 text-sm">Threats Identified</p>
              <p className="text-4xl font-bold text-red-100 mt-2">
                {analysisResults.threat_indicators?.total_threats_identified || analysisResults.anomalies_detected || 0}
              </p>
            </div>
            <div className="bg-gradient-to-br from-orange-900/60 to-orange-800/40 rounded-xl p-6 border border-orange-500/30">
              <p className="text-orange-300 text-sm">Risk Score</p>
              <p className="text-4xl font-bold text-orange-100 mt-2">{analysisResults.risk_score || 0}</p>
            </div>
            <div className="bg-gradient-to-br from-amber-900/60 to-amber-800/40 rounded-xl p-6 border border-amber-500/30">
              <p className="text-amber-300 text-sm">Dataset Type</p>
              <p className="text-lg font-bold text-amber-100 mt-2">{analysisResults.dataset_type || 'Unknown'}</p>
            </div>
            <div className="bg-gradient-to-br from-emerald-900/60 to-emerald-800/40 rounded-xl p-6 border border-emerald-500/30">
              <p className="text-emerald-300 text-sm">Overall Risk</p>
              <p className="text-lg font-bold text-emerald-100 mt-2">{analysisResults.overall_risk || 'N/A'}</p>
            </div>
          </div>

          <div className="glass-card rounded-xl p-6 border border-slate-200">
            <div className="flex flex-col gap-1 md:flex-row md:items-center md:justify-between mb-4">
              <h3 className="text-lg font-semibold text-slate-800">AI Visual Analytics</h3>
              <span className="text-xs px-2 py-1 rounded bg-indigo-100 text-indigo-700 font-semibold">
                {aiModelLabel}
              </span>
            </div>
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
              <div className="rounded-lg border border-slate-200 p-4 bg-white">
                <p className="text-sm font-semibold text-slate-700 mb-3">Risk Gauge</p>
                <div className="h-64">
                  <Doughnut data={aiRiskGaugeData} options={pieChartOptions} />
                </div>
              </div>
              <div className="rounded-lg border border-slate-200 p-4 bg-white">
                <p className="text-sm font-semibold text-slate-700 mb-3">Severity Composition</p>
                <div className="h-64">
                  <Bar data={aiSeverityStackData} options={stackedChartOptions} />
                </div>
              </div>
              <div className="rounded-lg border border-slate-200 p-4 bg-white">
                <p className="text-sm font-semibold text-slate-700 mb-3">MITRE Technique Hits</p>
                <div className="h-64">
                  <Bar data={aiMitreChartData} options={chartOptions} />
                </div>
              </div>
              <div className="rounded-lg border border-slate-200 p-4 bg-white">
                <p className="text-sm font-semibold text-slate-700 mb-3">IOC Type Distribution</p>
                <div className="h-64">
                  <Pie data={aiIocTypeData} options={pieChartOptions} />
                </div>
              </div>
              <div className="rounded-lg border border-slate-200 p-4 bg-white xl:col-span-2">
                <p className="text-sm font-semibold text-slate-700 mb-3">Triage Queue Severity</p>
                <div className="h-64">
                  <Line data={aiTriageData} options={chartOptions} />
                </div>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            <div className="glass-card rounded-xl p-6 border border-slate-200">
              <h3 className="text-lg font-semibold mb-2 text-slate-800 flex items-center">
                <Zap className="h-5 w-5 mr-2 text-fuchsia-600" />
                Attack Storyline
              </h3>
              <p className="text-sm text-slate-700">
                {attackStoryline?.headline || 'No clear attack storyline could be reconstructed from this dataset.'}
              </p>
              {attackStoryline?.narrative ? (
                <p className="text-xs text-slate-500 mt-2">{attackStoryline.narrative}</p>
              ) : null}
              <div className="mt-4 space-y-2">
                {storylineStages.length === 0 ? (
                  <p className="text-sm text-slate-500">No sequence stages detected.</p>
                ) : storylineStages.slice(0, 6).map((stage, idx) => (
                  <div key={`stage-${idx}`} className="rounded-lg border border-slate-200 p-3 bg-slate-50">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-sm font-semibold text-slate-800">{stage.phase || 'Stage'}</p>
                      <span className="text-xs px-2 py-1 rounded-full bg-slate-200 text-slate-700">
                        {(Number(stage.confidence || 0) * 100).toFixed(1)}% confidence
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 mt-1">{stage.summary || 'Suspicious sequence signal.'}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="glass-card rounded-xl p-6 border border-slate-200">
              <h3 className="text-lg font-semibold mb-2 text-slate-800 flex items-center">
                <Shield className="h-5 w-5 mr-2 text-cyan-600" />
                MITRE Coverage
              </h3>
              <div className="flex items-center gap-2 mb-3">
                <span className="text-sm text-slate-600">Coverage Score:</span>
                <span className="px-2 py-1 rounded bg-cyan-100 text-cyan-700 font-semibold text-sm">
                  {mitreCoverage?.coverage_score ?? 0}/100
                </span>
              </div>
              {mitreTechniques.length === 0 ? (
                <p className="text-sm text-slate-500">No ATT&CK techniques mapped yet.</p>
              ) : (
                <div className="space-y-2">
                  {mitreTechniques.slice(0, 8).map((tech, idx) => (
                    <div key={`mitre-${idx}`} className="rounded-lg border border-slate-200 p-3 bg-slate-50">
                      <div className="flex items-center justify-between gap-2">
                        <p className="text-sm font-semibold text-slate-800">{tech.technique}</p>
                        <span className="text-xs px-2 py-1 rounded bg-orange-100 text-orange-700">
                          {tech.tactic || 'Other'}
                        </span>
                      </div>
                      <p className="text-xs text-slate-600 mt-1">
                        Count: {tech.count || 0} | Confidence: {(Number(tech.confidence || 0) * 100).toFixed(1)}%
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            <div className="glass-card rounded-xl p-6 border border-slate-200">
              <h3 className="text-lg font-semibold mb-3 text-slate-800 flex items-center">
                <Activity className="h-5 w-5 mr-2 text-red-500" />
                IOC Watchlist
              </h3>
              {iocWatchlist.length === 0 ? (
                <p className="text-sm text-slate-500">No high-priority IOCs extracted from this run.</p>
              ) : (
                <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
                  {iocWatchlist.slice(0, 12).map((ioc, idx) => (
                    <div key={`ioc-${idx}`} className="rounded-lg border border-slate-200 p-3 bg-slate-50">
                      <div className="flex items-center justify-between gap-2">
                        <p className="text-xs font-mono text-slate-800 break-all">{ioc.ioc_value}</p>
                        <span className="text-xs px-2 py-1 rounded bg-red-100 text-red-700">
                          {ioc.ioc_type}
                        </span>
                      </div>
                      <p className="text-xs text-slate-600 mt-1">
                        Priority: {Number(ioc.priority_score || 0).toFixed(1)} | Confidence: {(Number(ioc.confidence || 0) * 100).toFixed(1)}%
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="glass-card rounded-xl p-6 border border-slate-200">
              <h3 className="text-lg font-semibold mb-3 text-slate-800 flex items-center">
                <Lock className="h-5 w-5 mr-2 text-emerald-600" />
                Response Playbook
              </h3>
              {responsePlaybook.length === 0 ? (
                <p className="text-sm text-slate-500">No prioritized response actions generated.</p>
              ) : (
                <div className="space-y-3">
                  {responsePlaybook.slice(0, 6).map((action, idx) => (
                    <div key={`playbook-${idx}`} className="rounded-lg border border-slate-200 p-3 bg-slate-50">
                      <div className="flex items-center justify-between gap-2">
                        <p className="text-sm font-semibold text-slate-800">{action.title || 'Action'}</p>
                        <span className="text-xs px-2 py-1 rounded bg-emerald-100 text-emerald-700">
                          {action.priority || 'P3'}
                        </span>
                      </div>
                      <p className="text-xs text-slate-600 mt-1">{action.rationale || ''}</p>
                      <p className="text-xs text-slate-500 mt-1">
                        Owner: {action.owner || 'SOC'} | ETA: {action.eta_minutes || 0} min
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="glass-card rounded-xl p-6 border border-slate-200">
            <h3 className="text-lg font-semibold mb-3 text-slate-800 flex items-center">
              <AlertTriangle className="h-5 w-5 mr-2 text-orange-500" />
              Triage Queue
            </h3>
            {triageQueue.length === 0 ? (
              <p className="text-sm text-slate-500">No triage items available.</p>
            ) : (
              <div className="space-y-2">
                {triageQueue.slice(0, 10).map((item, idx) => (
                  <div key={`triage-${idx}`} className="rounded-lg border border-slate-200 p-3 bg-slate-50">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-sm font-semibold text-slate-800">{item.summary || 'Suspicious finding'}</p>
                      <span className="text-xs px-2 py-1 rounded bg-orange-100 text-orange-700">
                        Priority {Number(item.priority_score || 0).toFixed(1)}
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 mt-1">
                      {item.kind || 'item'} | Severity: {(item.severity || 'low').toUpperCase()} | Confidence: {(Number(item.confidence || 0) * 100).toFixed(1)}%
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="glass-card rounded-xl p-6 border border-slate-200">
            <details>
              <summary className="text-lg font-semibold text-slate-800 cursor-pointer">AI Analysis Output (Raw JSON)</summary>
              <pre className="bg-slate-900 text-slate-100 text-xs rounded-lg p-4 overflow-x-auto mt-3">
                {JSON.stringify(analysisResults, null, 2)}
              </pre>
            </details>
          </div>
        </div>
      )}

      <div className="glass-card rounded-2xl p-6 border border-slate-200">
        <h2 className="text-xl font-semibold mb-4 flex items-center text-slate-800">
          <FileText className="h-5 w-5 mr-2 text-cyan-600" />
          Evidence Locker
        </h2>
        {lockerError ? (
          <p className="text-sm text-red-500 mb-3">{lockerError}</p>
        ) : null}
        {loadingDatasets ? (
          <p className="text-sm text-slate-500">Loading evidence records...</p>
        ) : null}
        {!loadingDatasets && datasets.length === 0 ? (
          <p className="text-sm text-slate-500">No evidence files stored yet.</p>
        ) : null}
        <div className="space-y-2">
          {datasets.map((ds, idx) => {
            const name = ds.filename || ds.name || 'Unknown';
            const isDeleting = activeDatasetAction === `delete:${name}`;
            const isDownloading = activeDatasetAction === `download:${name}`;
            const isActive = String(liveView?.dataset_name || '') === String(name);
            return (
              <div key={`${name}-${idx}`} className={`flex items-center justify-between p-3 rounded-lg border ${isActive ? 'border-blue-300 bg-blue-50/60' : 'border-slate-200 bg-slate-50'}`}>
                <div className="flex-1">
                  <p className="font-medium text-slate-800">{name}</p>
                  <p className="text-xs text-slate-500">
                    {((ds.size_bytes || ds.size || 0) / 1024).toFixed(2)} KB | {ds.timestamp || ds.created_at || 'unknown time'}
                  </p>
                                    <p className="text-xs text-slate-500 font-mono mt-1">SHA-256: {(ds.hash || '').substring(0, 16) || 'n/a'}{ds.hash ? '...' : ''}</p>
                </div>
                <div className="ml-3 flex items-center gap-2">
                  <button
                    onClick={() => handleOpenDataset(ds)}
                    disabled={isDeleting || isDownloading}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold border border-cyan-200 text-cyan-700 bg-cyan-50 hover:bg-cyan-100 transition ${isDeleting || isDownloading ? 'opacity-60 cursor-not-allowed' : ''}`}
                  >
                    Open
                  </button>
                  <button
                    onClick={() => handleDownloadDataset(ds)}
                    disabled={isDeleting || isDownloading}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold border border-blue-200 text-blue-700 bg-blue-50 hover:bg-blue-100 transition ${isDeleting || isDownloading ? 'opacity-60 cursor-not-allowed' : ''}`}
                  >
                    {isDownloading ? 'Downloading...' : 'Download'}
                  </button>
                  <button
                    onClick={() => handleDeleteDataset(ds)}
                    disabled={isDeleting || isDownloading}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold border border-red-200 text-red-700 bg-red-50 hover:bg-red-100 transition ${isDeleting || isDownloading ? 'opacity-60 cursor-not-allowed' : ''}`}
                  >
                    {isDeleting ? 'Deleting...' : 'Delete'}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
