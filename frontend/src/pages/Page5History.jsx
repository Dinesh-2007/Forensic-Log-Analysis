import React, { useEffect, useMemo, useState } from 'react';
import { Clock3, RefreshCw, Download, Database, Activity, AlertTriangle } from 'lucide-react';
import axios from 'axios';

const API_BASE = 'http://localhost:5006/api';

const formatTimestamp = (value) => {
  if (!value) return 'N/A';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString();
};

const riskBadgeClass = (level) => {
  const raw = String(level || '').toLowerCase();
  if (raw === 'critical' || raw === 'high') {
    return 'bg-red-500/20 text-red-500 border border-red-500/30';
  }
  if (raw === 'medium' || raw === 'warning' || raw === 'error') {
    return 'bg-amber-500/20 text-amber-600 border border-amber-500/30';
  }
  return 'bg-emerald-500/20 text-emerald-600 border border-emerald-500/30';
};

const csvEscape = (value) => {
  if (value === null || value === undefined) return '';
  const raw = typeof value === 'object' ? JSON.stringify(value) : String(value);
  return /[",\r\n]/.test(raw) ? `"${raw.replace(/"/g, '""')}"` : raw;
};

const buildSnapshotRows = (snapshot) => {
  const data = snapshot?.data || {};
  const datasets = [
    { name: 'events', rows: data.events || [] },
    { name: 'processes', rows: data.processes || [] },
    { name: 'network', rows: data.network || [] },
    { name: 'registry', rows: data.registry || [] },
    { name: 'files', rows: data.files || [] },
    { name: 'auth', rows: data.auth || [] },
    { name: 'system', rows: data.system || [] },
    { name: 'forensic_images', rows: data.forensic_images || [] },
  ];

  const combined = [];
  datasets.forEach(({ name, rows }) => {
    (Array.isArray(rows) ? rows : []).forEach((row, index) => {
      combined.push({
        dataset: name,
        row_index: index + 1,
        ...(row || {}),
      });
    });
  });
  return combined;
};

export default function Page5History() {
  const [entries, setEntries] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selectedCaseId, setSelectedCaseId] = useState('');
  const [snapshotLoading, setSnapshotLoading] = useState(false);
  const [snapshotError, setSnapshotError] = useState('');
  const [snapshot, setSnapshot] = useState(null);

  const fetchHistory = async () => {
    setError('');
    try {
      const response = await axios.get(`${API_BASE}/scrape/history`, {
        params: { limit: 200, lookback_days: 0 },
      });
      const rows = Array.isArray(response?.data?.entries) ? response.data.entries : [];
      setEntries(rows);
      if (rows.length === 0) {
        setSelectedCaseId('');
        setSnapshot(null);
        return;
      }
      const stillExists = rows.some((row) => String(row?.case_id || '') === String(selectedCaseId || ''));
      const nextCase = stillExists ? selectedCaseId : String(rows[0]?.case_id || '');
      if (nextCase && nextCase !== selectedCaseId) {
        setSelectedCaseId(nextCase);
      }
    } catch (err) {
      console.error('History fetch failed:', err);
      setError(err?.response?.data?.detail || 'Failed to load scan history');
      setEntries([]);
      setSnapshot(null);
    } finally {
      setLoading(false);
    }
  };

  const loadSnapshot = async (caseId) => {
    const cid = String(caseId || '').trim();
    if (!cid) return;
    setSnapshotLoading(true);
    setSnapshotError('');
    try {
      const response = await axios.get(`${API_BASE}/scrape/historical-data`, {
        params: {
          latest_only: true,
          case_id: cid,
          max_rows: 5000,
          include_vector: false,
        },
      });
      setSnapshot(response.data);
    } catch (err) {
      console.error('Snapshot load failed:', err);
      setSnapshot(null);
      setSnapshotError(err?.response?.data?.detail || 'Failed to load snapshot data');
    } finally {
      setSnapshotLoading(false);
    }
  };

  useEffect(() => {
    fetchHistory();
    const timer = setInterval(fetchHistory, 30000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (selectedCaseId) {
      loadSnapshot(selectedCaseId);
    }
  }, [selectedCaseId]);

  const snapshotCounts = useMemo(() => {
    const data = snapshot?.data || {};
    return {
      events: Array.isArray(data.events) ? data.events.length : 0,
      processes: Array.isArray(data.processes) ? data.processes.length : 0,
      network: Array.isArray(data.network) ? data.network.length : 0,
      registry: Array.isArray(data.registry) ? data.registry.length : 0,
      files: Array.isArray(data.files) ? data.files.length : 0,
      auth: Array.isArray(data.auth) ? data.auth.length : 0,
      system: Array.isArray(data.system) ? data.system.length : 0,
      forensic_images: Array.isArray(data.forensic_images) ? data.forensic_images.length : 0,
    };
  }, [snapshot]);

  const selectedEntry = useMemo(
    () => entries.find((row) => String(row?.case_id || '') === String(selectedCaseId || '')),
    [entries, selectedCaseId]
  );

  const handleExportSnapshot = () => {
    if (!snapshot) {
      return;
    }
    const rows = buildSnapshotRows(snapshot);
    if (rows.length === 0) {
      alert('No rows available in selected snapshot.');
      return;
    }
    const headers = Array.from(
      rows.reduce((set, row) => {
        Object.keys(row).forEach((key) => set.add(key));
        return set;
      }, new Set(['dataset', 'row_index']))
    );
    const orderedHeaders = [
      'dataset',
      'row_index',
      ...headers.filter((h) => h !== 'dataset' && h !== 'row_index'),
    ];
    const lines = [
      orderedHeaders.join(','),
      ...rows.map((row) => orderedHeaders.map((header) => csvEscape(row[header])).join(',')),
    ];
    const csv = lines.join('\r\n');
    const fileName = `history-snapshot-${selectedCaseId || 'scan'}.csv`;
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

  return (
    <div className="space-y-6">
      <div className="glass-card rounded-2xl p-6 border border-slate-200">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div>
            <h2 className="text-2xl font-bold text-slate-800 flex items-center gap-2">
              <Clock3 className="h-6 w-6 text-blue-600" />
              Scan History
            </h2>
            <p className="text-slate-500 mt-1">
              Initially empty. Every Live Sentinel scan is stored here for later retrieval.
            </p>
          </div>
          <button
            onClick={fetchHistory}
            className="px-4 py-2 rounded-xl border border-slate-300 text-slate-700 hover:bg-slate-100 transition flex items-center gap-2"
          >
            <RefreshCw className="h-4 w-4" />
            Refresh
          </button>
        </div>
      </div>

      {error ? (
        <div className="rounded-xl border border-red-300 bg-red-50 text-red-700 px-4 py-3 text-sm">
          {error}
        </div>
      ) : null}

      {loading ? (
        <div className="glass-panel rounded-2xl p-8 border border-slate-200 text-center text-slate-500">
          Loading history...
        </div>
      ) : null}

      {!loading && entries.length === 0 ? (
        <div className="glass-panel rounded-2xl p-10 border border-slate-200 text-center">
          <Database className="h-12 w-12 mx-auto text-slate-300 mb-3" />
          <h3 className="text-lg font-semibold text-slate-700">No scan history yet</h3>
          <p className="text-sm text-slate-500 mt-2">
            Run a scan from Live Sentinel. The results will appear here automatically.
          </p>
        </div>
      ) : null}

      {!loading && entries.length > 0 ? (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
          <div className="xl:col-span-1 glass-panel rounded-2xl border border-slate-200 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
              <h3 className="text-sm font-semibold text-slate-700">
                Saved Scans ({entries.length})
              </h3>
            </div>
            <div className="max-h-[640px] overflow-y-auto divide-y divide-slate-100">
              {entries.map((row, idx) => {
                const caseId = String(row?.case_id || '');
                const active = caseId === selectedCaseId;
                const counts = row?.artifact_counts || {};
                return (
                  <button
                    key={String(row?._scrape_id || `${caseId || 'case'}-${row?.timestamp || 'ts'}-${idx}`)}
                    onClick={() => setSelectedCaseId(caseId)}
                    className={`w-full text-left px-4 py-4 transition ${active ? 'bg-blue-50' : 'hover:bg-slate-50'}`}
                  >
                    <div className="flex items-center justify-between">
                      <p className="text-sm font-semibold text-slate-800">{caseId || 'Unknown case'}</p>
                      <span className={`px-2 py-1 rounded-full text-xs font-medium ${riskBadgeClass(row?.risk_level)}`}>
                        {String(row?.risk_level || 'low').toUpperCase()}
                      </span>
                    </div>
                    <p className="text-xs text-slate-500 mt-1">{formatTimestamp(row?.timestamp)}</p>
                    <div className="mt-2 grid grid-cols-3 gap-2 text-xs text-slate-600">
                      <span>Evt {counts?.events || 0}</span>
                      <span>Proc {counts?.processes || 0}</span>
                      <span>Net {counts?.network || 0}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="xl:col-span-2 space-y-6">
            <div className="glass-panel rounded-2xl p-5 border border-slate-200">
              <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                <div>
                  <h3 className="text-lg font-semibold text-slate-800">
                    Snapshot Details
                  </h3>
                  {selectedEntry ? (
                    <p className="text-sm text-slate-500 mt-1">
                      Case {selectedEntry.case_id} | {formatTimestamp(selectedEntry.timestamp)}
                    </p>
                  ) : (
                    <p className="text-sm text-slate-500 mt-1">Select a scan to view details.</p>
                  )}
                </div>
                <button
                  onClick={handleExportSnapshot}
                  disabled={!snapshot || snapshotLoading}
                  className={`px-4 py-2 rounded-xl border transition flex items-center gap-2 ${
                    !snapshot || snapshotLoading
                      ? 'border-slate-200 text-slate-400 cursor-not-allowed'
                      : 'border-blue-300 text-blue-700 hover:bg-blue-50'
                  }`}
                >
                  <Download className="h-4 w-4" />
                  Export Snapshot
                </button>
              </div>

              {snapshotError ? (
                <div className="mt-4 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">
                  {snapshotError}
                </div>
              ) : null}

              {snapshotLoading ? (
                <p className="mt-4 text-sm text-slate-500">Loading selected snapshot...</p>
              ) : null}

              {!snapshotLoading && snapshot ? (
                <div className="mt-4 grid grid-cols-2 md:grid-cols-4 gap-3">
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <p className="text-xs text-slate-500">Events</p>
                    <p className="text-xl font-semibold text-slate-800">{snapshotCounts.events}</p>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <p className="text-xs text-slate-500">Processes</p>
                    <p className="text-xl font-semibold text-slate-800">{snapshotCounts.processes}</p>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <p className="text-xs text-slate-500">Network</p>
                    <p className="text-xl font-semibold text-slate-800">{snapshotCounts.network}</p>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <p className="text-xs text-slate-500">Registry</p>
                    <p className="text-xl font-semibold text-slate-800">{snapshotCounts.registry}</p>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <p className="text-xs text-slate-500">Files</p>
                    <p className="text-xl font-semibold text-slate-800">{snapshotCounts.files}</p>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <p className="text-xs text-slate-500">Auth</p>
                    <p className="text-xl font-semibold text-slate-800">{snapshotCounts.auth}</p>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <p className="text-xs text-slate-500">System</p>
                    <p className="text-xl font-semibold text-slate-800">{snapshotCounts.system}</p>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <p className="text-xs text-slate-500">Forensic Images</p>
                    <p className="text-xl font-semibold text-slate-800">{snapshotCounts.forensic_images}</p>
                  </div>
                </div>
              ) : null}
            </div>

            <div className="glass-panel rounded-2xl border border-slate-200 overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex items-center gap-2">
                <Activity className="h-4 w-4 text-cyan-600" />
                <h4 className="text-sm font-semibold text-slate-700">Sample Events</h4>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full">
                  <thead className="bg-slate-100 border-b border-slate-200">
                    <tr>
                      <th className="p-3 text-left text-xs font-semibold text-sky-700 uppercase">Event ID</th>
                      <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase">Timestamp</th>
                      <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase">Source</th>
                      <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase">Level</th>
                      <th className="p-3 text-left text-xs font-semibold text-slate-600 uppercase">Computer</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {!snapshot || !Array.isArray(snapshot?.data?.events) || snapshot.data.events.length === 0 ? (
                      <tr>
                        <td colSpan="5" className="p-8 text-center text-slate-500">
                          No event rows available for this snapshot.
                        </td>
                      </tr>
                    ) : snapshot.data.events.slice(0, 25).map((event, index) => (
                      <tr key={`${event.EventID}-${event.Timestamp}-${index}`} className="hover:bg-slate-50">
                        <td className="p-3 text-sm font-mono text-sky-700">{event.EventID || '—'}</td>
                        <td className="p-3 text-sm text-slate-700">{formatTimestamp(event.Timestamp)}</td>
                        <td className="p-3 text-sm text-slate-700">{event.Source || '—'}</td>
                        <td className="p-3 text-sm">
                          <span className={`px-2 py-1 rounded-full text-xs font-medium ${riskBadgeClass(event.Level)}`}>
                            {String(event.Level || 'Information')}
                          </span>
                        </td>
                        <td className="p-3 text-sm text-slate-600">{event.Computer || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {selectedEntry && Number(selectedEntry?.warnings_count || 0) > 0 ? (
              <div className="rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-800 flex items-center gap-2">
                <AlertTriangle className="h-4 w-4" />
                This scan has {selectedEntry.warnings_count} warning(s). Review event and system rows before report export.
              </div>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
}
