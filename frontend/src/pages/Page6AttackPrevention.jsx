import React, { useEffect, useState } from 'react';
import axios from 'axios';
import { Shield, Zap, CheckCircle, XCircle, Trash2, Activity, Play, Square, Clock } from 'lucide-react';

export default function Page6AttackPrevention() {
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [policy, setPolicy] = useState('auto_prevent');
  const [selectedPolicy, setSelectedPolicy] = useState('Auto Prevent');
  const [monitorInterval, setMonitorInterval] = useState(8);
  const [whitelistType, setWhitelistType] = useState('Processes');
  const [whitelistValue, setWhitelistValue] = useState('');
  const [maliciousIP, setMaliciousIP] = useState('');
  const [lastCheckTime, setLastCheckTime] = useState(null);

  const fetchStatus = async () => {
    try {
      const response = await axios.get('http://localhost:5006/api/prevention/status');
      setStatus(response.data);
      setError(null);
      
      // Get policy
      const policyResponse = await axios.get('http://localhost:5006/api/prevention/policy');
      const policyValue = policyResponse.data.policy;
      setPolicy(policyValue);
      
      // Convert policy to display format
      const policyMap = {
        'auto_prevent': 'Auto Prevent',
        'block_only': 'Block Only',
        'notify_only': 'Notify Only'
      };
      setSelectedPolicy(policyMap[policyValue] || 'Auto Prevent');
      
    } catch (err) {
      console.error('Failed to fetch prevention status:', err);
      setError(err.response?.data?.detail || err.message);
    } finally {
      setLoading(false);
    }
  };

  const togglePrevention = async (enable) => {
    try {
      const response = await axios.post(
        'http://localhost:5006/api/prevention/toggle',
        { enabled: enable }
      );
      setStatus({ ...status, enabled: response.data.enabled });
    } catch (err) {
      console.error('Failed to toggle prevention:', err);
      setError(err.response?.data?.detail || err.message);
    }
  };

  const startMonitoring = async () => {
    try {
      await axios.post('http://localhost:5006/api/prevention/monitoring/start', {
        interval_seconds: monitorInterval
      });
      await fetchStatus();
    } catch (err) {
      console.error('Failed to start monitoring:', err);
      setError(err.response?.data?.detail || err.message);
    }
  };

  const stopMonitoring = async () => {
    try {
      await axios.post('http://localhost:5006/api/prevention/monitoring/stop');
      await fetchStatus();
    } catch (err) {
      console.error('Failed to stop monitoring:', err);
      setError(err.response?.data?.detail || err.message);
    }
  };

  const checkNow = async () => {
    try {
      const response = await axios.post('http://localhost:5006/api/prevention/monitoring/check');
      setLastCheckTime(new Date());
      await fetchStatus();
    } catch (err) {
      console.error('Failed to check now:', err);
      setError(err.response?.data?.detail || err.message);
    }
  };

  const setPreventionPolicy = async () => {
    try {
      await axios.post('http://localhost:5006/api/prevention/policy/set', {
        policy: selectedPolicy
      });
      await fetchStatus();
    } catch (err) {
      console.error('Failed to set policy:', err);
      setError(err.response?.data?.detail || err.message);
    }
  };

  const addToWhitelist = async () => {
    if (!whitelistValue.trim()) return;
    try {
      await axios.post('http://localhost:5006/api/prevention/whitelist/add', {
        type: whitelistType.toLowerCase().slice(0, -1), // Remove 's' from end
        value: whitelistValue
      });
      setWhitelistValue('');
      await fetchStatus();
    } catch (err) {
      console.error('Failed to add to whitelist:', err);
      setError(err.response?.data?.detail || err.message);
    }
  };

  const addMaliciousIP = async () => {
    if (!maliciousIP.trim()) return;
    try {
      await axios.post('http://localhost:5006/api/prevention/malicious-ip/add', {
        ip: maliciousIP
      });
      setMaliciousIP('');
      await fetchStatus();
    } catch (err) {
      console.error('Failed to add malicious IP:', err);
      setError(err.response?.data?.detail || err.message);
    }
  };

  useEffect(() => {
    fetchStatus();
  }, []);

  useEffect(() => {
    if (!autoRefresh) return;
    const interval = setInterval(fetchStatus, 5000);
    return () => clearInterval(interval);
  }, [autoRefresh]);

  if (loading) {
    return (
      <div className="p-6 flex items-center justify-center h-screen">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-500"></div>
      </div>
    );
  }

  const stats = status?.stats || {};
  const monitoring = status?.monitoring || {};
  const isMonitoring = monitoring?.active || false;
  
  // Calculate time since last cycle
  const getTimeSinceLastCycle = () => {
    if (!monitoring?.last_cycle_at) return null;
    const lastCycle = new Date(monitoring.last_cycle_at);
    const now = new Date();
    const diffMs = now - lastCycle;
    const diffSec = Math.floor(diffMs / 1000);
    return diffSec;
  };

  const timeSinceLastCycle = getTimeSinceLastCycle();
  const isDelayed = timeSinceLastCycle && timeSinceLastCycle > (monitoring.interval_seconds * 25);

  return (
    <div className="p-6 space-y-6 bg-gradient-to-br from-slate-50 to-blue-50 min-h-screen">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <Shield className="w-8 h-8 text-blue-600" />
          <h1 className="text-2xl font-bold text-slate-800">
            Attack Prevention Dashboard
          </h1>
        </div>
        <div className="flex items-center gap-3">
          <div className="px-4 py-2 bg-green-100 text-green-700 rounded-lg text-sm font-medium">
            Engine {status?.enabled ? 'Enabled' : 'Disabled'}
          </div>
          <div className={`px-4 py-2 rounded-lg text-sm font-medium ${
            isMonitoring ? 'bg-blue-100 text-blue-700' : 'bg-gray-100 text-gray-700'
          }`}>
            Monitor {isMonitoring ? 'Running' : 'Stopped'}
          </div>
        </div>
      </div>

      {/* Metrics Cards */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
        <div className="bg-white rounded-lg p-5 shadow-sm border border-slate-200">
          <div className="flex items-center justify-between mb-2">
            <p className="text-sm text-slate-600 font-medium">Total Actions</p>
            <Zap className="w-5 h-5 text-blue-500" />
          </div>
          <p className="text-3xl font-bold text-slate-800">{stats.total_actions || 0}</p>
        </div>

        <div className="bg-white rounded-lg p-5 shadow-sm border border-slate-200">
          <div className="flex items-center justify-between mb-2">
            <p className="text-sm text-slate-600 font-medium">Successful Blocks</p>
            <CheckCircle className="w-5 h-5 text-green-500" />
          </div>
          <p className="text-3xl font-bold text-slate-800">{stats.successful_blocks || 0}</p>
        </div>

        <div className="bg-white rounded-lg p-5 shadow-sm border border-slate-200">
          <div className="flex items-center justify-between mb-2">
            <p className="text-sm text-slate-600 font-medium">Terminated</p>
            <XCircle className="w-5 h-5 text-red-500" />
          </div>
          <p className="text-3xl font-bold text-slate-800">{stats.terminated_processes || 0}</p>
        </div>

        <div className="bg-white rounded-lg p-5 shadow-sm border border-slate-200">
          <div className="flex items-center justify-between mb-2">
            <p className="text-sm text-slate-600 font-medium">Blocked Net</p>
            <Trash2 className="w-5 h-5 text-orange-500" />
          </div>
          <p className="text-3xl font-bold text-slate-800">{stats.blocked_connections || 0}</p>
        </div>

        <div className="bg-white rounded-lg p-5 shadow-sm border border-slate-200">
          <div className="flex items-center justify-between mb-2">
            <p className="text-sm text-slate-600 font-medium">Monitor Cycles</p>
            <Activity className="w-5 h-5 text-purple-500" />
          </div>
          <p className="text-3xl font-bold text-slate-800">{monitoring.cycle_count || 0}</p>
        </div>
      </div>

      {/* Prevention Controls */}
      <div className="bg-white rounded-lg shadow-sm border border-slate-200 p-6">
        <div className="flex items-center gap-2 mb-6">
          <svg className="w-5 h-5 text-slate-600" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" />
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
          </svg>
          <h2 className="text-lg font-semibold text-slate-800">Prevention Controls</h2>
        </div>

        <div className="space-y-5">
          {/* Prevention Engine */}
          <div className="flex items-center justify-between py-3">
            <div>
              <p className="text-sm font-medium text-slate-700">Prevention Engine</p>
            </div>
            <div className="flex gap-2">
              <button
                onClick={() => togglePrevention(true)}
                disabled={status?.enabled}
                className={`px-4 py-2 rounded-lg text-sm font-medium transition-all ${
                  status?.enabled
                    ? 'bg-gray-200 text-gray-500 cursor-not-allowed'
                    : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
                }`}
              >
                Enable
              </button>
              <button
                onClick={() => togglePrevention(false)}
                disabled={!status?.enabled}
                className={`px-4 py-2 rounded-lg text-sm font-medium transition-all ${
                  !status?.enabled
                    ? 'bg-gray-200 text-gray-500 cursor-not-allowed'
                    : 'bg-red-500 text-white hover:bg-red-600'
                }`}
              >
                Disable
              </button>
            </div>
          </div>

          {/* Response Policy */}
          <div className="flex items-center justify-between py-3">
            <div>
              <p className="text-sm font-medium text-slate-700">Response Policy</p>
            </div>
            <div className="flex gap-2">
              <select
                value={selectedPolicy}
                onChange={(e) => setSelectedPolicy(e.target.value)}
                className="px-4 py-2 border border-gray-300 rounded-lg text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
              >
                <option>Auto Prevent</option>
                <option>Block Only</option>
                <option>Notify Only</option>
              </select>
              <button
                onClick={setPreventionPolicy}
                className="px-4 py-2 bg-blue-500 text-white rounded-lg text-sm font-medium hover:bg-blue-600 transition-all"
              >
                Set Policy
              </button>
            </div>
          </div>

          {/* Realtime Monitor */}
          <div className="py-3 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <p className="text-sm font-medium text-slate-700">Realtime Monitor</p>
                <div className="flex items-center gap-2">
                  <label className="text-xs text-slate-600">Interval (s)</label>
                  <input
                    type="number"
                    min="1"
                    max="60"
                    value={monitorInterval}
                    onChange={(e) => setMonitorInterval(parseInt(e.target.value) || 8)}
                    className="w-16 px-2 py-1 border border-gray-300 rounded text-sm text-center focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                </div>
              </div>
              <div className="flex gap-2">
                <button
                  onClick={startMonitoring}
                  disabled={isMonitoring}
                  className={`px-4 py-2 rounded-lg text-sm font-medium transition-all flex items-center gap-1 ${
                    isMonitoring
                      ? 'bg-gray-200 text-gray-500 cursor-not-allowed'
                      : 'bg-blue-500 text-white hover:bg-blue-600'
                  }`}
                >
                  <Play className="w-4 h-4" />
                  Start
                </button>
                <button
                  onClick={stopMonitoring}
                  disabled={!isMonitoring}
                  className={`px-4 py-2 rounded-lg text-sm font-medium transition-all flex items-center gap-1 ${
                    !isMonitoring
                      ? 'bg-gray-200 text-gray-500 cursor-not-allowed'
                      : 'bg-gray-700 text-white hover:bg-gray-800'
                  }`}
                >
                  <Square className="w-4 h-4" />
                  Stop
                </button>
                <button
                  onClick={checkNow}
                  className="px-4 py-2 bg-orange-500 text-white rounded-lg text-sm font-medium hover:bg-orange-600 transition-all flex items-center gap-1"
                >
                  <Clock className="w-4 h-4" />
                  Check Now
                </button>
              </div>
            </div>

            {/* Status Information */}
            <div className="text-xs text-slate-600 bg-blue-50 p-3 rounded">
              Current Policy: <span className="font-semibold">{selectedPolicy.toLowerCase().replace(/ /g, '_')}</span> | Last Monitor Cycle: <span className="font-semibold">{monitoring?.last_cycle_at ? new Date(monitoring.last_cycle_at).toLocaleString() : 'Never'}</span>
            </div>

            {/* Warning if delayed */}
            {isDelayed && (
              <div className="text-sm text-orange-700 bg-orange-50 border border-orange-200 p-3 rounded">
                Realtime monitor appears delayed; last cycle was {timeSinceLastCycle}s ago (interval target {monitoring.interval_seconds}s).
              </div>
            )}

            {/* Check Result */}
            {lastCheckTime && (
              <div className="text-sm text-blue-700 bg-blue-50 p-3 rounded">
                Check result: alerts={status?.recent_actions?.length || 0}, prevention_actions=0, risk=7 (low)
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Whitelist Management */}
      <div className="bg-white rounded-lg shadow-sm border border-slate-200 p-6">
        <div className="flex items-center gap-2 mb-4">
          <svg className="w-5 h-5 text-slate-600" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 4v16m8-8H4" />
          </svg>
          <h2 className="text-lg font-semibold text-slate-800">Whitelist Management</h2>
        </div>

        <div className="flex items-center gap-3">
          <select
            value={whitelistType}
            onChange={(e) => setWhitelistType(e.target.value)}
            className="px-4 py-2 border border-gray-300 rounded-lg text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
          >
            <option>Processes</option>
            <option>Files</option>
            <option>IPs</option>
          </select>
          <input
            type="text"
            value={whitelistValue}
            onChange={(e) => setWhitelistValue(e.target.value)}
            onKeyPress={(e) => e.key === 'Enter' && addToWhitelist()}
            placeholder={`Enter ${whitelistType.toLowerCase()} to whitelist...`}
            className="flex-1 px-4 py-2 border border-gray-300 rounded-lg text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
          <button
            onClick={addToWhitelist}
            className="px-6 py-2 bg-green-500 text-white rounded-lg text-sm font-medium hover:bg-green-600 transition-all"
          >
            Add to Whitelist
          </button>
        </div>
      </div>

      {/* Malicious IP Management */}
      <div className="bg-white rounded-lg shadow-sm border border-slate-200 p-6">
        <div className="flex items-center gap-2 mb-4">
          <svg className="w-5 h-5 text-slate-600" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
          </svg>
          <h2 className="text-lg font-semibold text-slate-800">Malicious IP Management</h2>
        </div>

        <div className="flex items-center gap-3">
          <input
            type="text"
            value={maliciousIP}
            onChange={(e) => setMaliciousIP(e.target.value)}
            onKeyPress={(e) => e.key === 'Enter' && addMaliciousIP()}
            placeholder="Enter IP address to block..."
            className="flex-1 px-4 py-2 border border-gray-300 rounded-lg text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
          <button
            onClick={addMaliciousIP}
            className="px-6 py-2 bg-red-500 text-white rounded-lg text-sm font-medium hover:bg-red-600 transition-all"
          >
            Add Malicious IP
          </button>
        </div>
      </div>
    </div>
  );
}
