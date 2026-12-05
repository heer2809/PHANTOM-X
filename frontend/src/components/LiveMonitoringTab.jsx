import React, { useState } from 'react';
import {
  Activity,
  Filter,
  Search,
  Pause,
  Play,
  Trash2,
  Eye,
  ShieldAlert,
  ArrowUpDown,
  Download
} from 'lucide-react';

export default function LiveMonitoringTab({
  events = [],
  totalEvents = 0,
  onSelectEvent,
  onFilterChange,
  filters,
  onClearEvents,
  isLive = true,
  onToggleLive
}) {
  const [searchTerm, setSearchTerm] = useState(filters.source_ip || '');

  const categories = [
    'All',
    'SSH Brute-Force',
    'Port Scanning',
    'Suspicious Shell Command',
    'HTTP Probing',
    'IoT Unauthorized Access',
    'Database Enumeration',
    'Anomalous Interaction'
  ];

  const honeypots = [
    'All',
    'SSH Honeypot',
    'Telnet Honeypot',
    'HTTP Honeypot',
    'IoT Device Honeypot',
    'Fake Database Honeypot'
  ];

  const severities = ['All', 'Critical', 'High', 'Medium', 'Low'];

  const severityBadgeClass = (sev) => {
    switch (sev?.toLowerCase()) {
      case 'critical':
        return 'text-rose-400 bg-rose-950/60 border-rose-800';
      case 'high':
        return 'text-orange-400 bg-orange-950/60 border-orange-800';
      case 'medium':
        return 'text-amber-400 bg-amber-950/60 border-amber-800';
      default:
        return 'text-emerald-400 bg-emerald-950/60 border-emerald-800';
    }
  };

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    onFilterChange({ ...filters, source_ip: searchTerm });
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl font-mono font-bold text-slate-100 flex items-center space-x-2">
            <Activity className="w-5 h-5 text-cyan-400" />
            <span>REAL-TIME ATTACK MONITORING CONSOLE</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Real-time WebSocket event ingestion pipeline capturing unauthorized interaction telemetry across all decoys.
          </p>
        </div>

        {/* Live streaming controls */}
        <div className="mt-3 md:mt-0 flex items-center space-x-3 text-xs font-mono">
          <button
            onClick={onToggleLive}
            className={`px-3 py-1.5 rounded-lg border font-medium flex items-center space-x-1.5 transition-all ${
              isLive
                ? 'bg-emerald-950/60 text-emerald-300 border-emerald-800/80 hover:bg-emerald-900/60'
                : 'bg-amber-950/60 text-amber-300 border-amber-800/80 hover:bg-amber-900/60'
            }`}
          >
            {isLive ? (
              <>
                <Pause className="w-3.5 h-3.5 text-emerald-400" />
                <span>FEED STREAMING</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5 text-amber-400" />
                <span>FEED PAUSED</span>
              </>
            )}
          </button>

          <button
            onClick={onClearEvents}
            className="p-1.5 text-slate-400 hover:text-rose-400 hover:bg-slate-800 rounded-lg transition-colors"
            title="Clear Event Log"
          >
            <Trash2 className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="p-4 rounded-xl bg-[#0c1424] border border-slate-800 space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          {/* Category Filter */}
          <div>
            <label className="text-[10px] font-mono text-slate-500 uppercase block mb-1">Attack Category</label>
            <select
              value={filters.category || 'All'}
              onChange={(e) => onFilterChange({ ...filters, category: e.target.value })}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-200 text-xs focus:outline-none focus:border-cyan-500"
            >
              {categories.map((c) => (
                <option key={c} value={c}>{c}</option>
              ))}
            </select>
          </div>

          {/* Severity Filter */}
          <div>
            <label className="text-[10px] font-mono text-slate-500 uppercase block mb-1">Severity Level</label>
            <select
              value={filters.severity || 'All'}
              onChange={(e) => onFilterChange({ ...filters, severity: e.target.value })}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-200 text-xs focus:outline-none focus:border-cyan-500"
            >
              {severities.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>

          {/* Honeypot Filter */}
          <div>
            <label className="text-[10px] font-mono text-slate-500 uppercase block mb-1">Target Honeypot</label>
            <select
              value={filters.honeypot || 'All'}
              onChange={(e) => onFilterChange({ ...filters, honeypot: e.target.value })}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-200 text-xs focus:outline-none focus:border-cyan-500"
            >
              {honeypots.map((h) => (
                <option key={h} value={h}>{h}</option>
              ))}
            </select>
          </div>

          {/* Source IP Search */}
          <div>
            <label className="text-[10px] font-mono text-slate-500 uppercase block mb-1">Attacker IP Search</label>
            <form onSubmit={handleSearchSubmit} className="relative">
              <input
                type="text"
                placeholder="e.g. 192.168.1.150"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-2.5 py-1.5 text-slate-200 text-xs font-mono focus:outline-none focus:border-cyan-500"
              />
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
            </form>
          </div>
        </div>
      </div>

      {/* Events Table */}
      <div className="rounded-xl bg-[#0c1424] border border-slate-800 overflow-hidden shadow-md">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="bg-slate-900/80 border-b border-slate-800 text-[10px] font-mono uppercase text-slate-400">
                <th className="py-3 px-3">Timestamp</th>
                <th className="py-3 px-3">Source IP : Port</th>
                <th className="py-3 px-3">Target Decoy</th>
                <th className="py-3 px-3">Protocol</th>
                <th className="py-3 px-3">Event Type</th>
                <th className="py-3 px-3">Captured Payload / Cmd</th>
                <th className="py-3 px-3">AI Score</th>
                <th className="py-3 px-3">Severity</th>
                <th className="py-3 px-3 text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
              {events.length > 0 ? (
                events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-900/40 transition-colors">
                    <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2.5 px-3 font-semibold text-cyan-300 whitespace-nowrap">
                      {ev.source_ip}
                      {ev.source_port ? <span className="text-slate-500 font-normal">:{ev.source_port}</span> : ''}
                    </td>
                    <td className="py-2.5 px-3 text-slate-200 whitespace-nowrap">
                      {ev.service_name} <span className="text-[10px] text-slate-500">({ev.destination_port})</span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">
                      {ev.protocol}
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                      <span className="px-1.5 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-800 text-[10px]">
                        {ev.event_type}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-emerald-300/90 max-w-[220px] truncate">
                      {ev.command_executed || ev.requested_username || ev.raw_payload || 'Handshake Probe'}
                    </td>
                    <td className="py-2.5 px-3 font-bold text-slate-200 whitespace-nowrap">
                      {Math.round(ev.threat_score)} <span className="text-[10px] text-slate-500 font-normal">/100</span>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className={`text-[10px] px-2 py-0.5 rounded border uppercase font-bold ${severityBadgeClass(ev.severity)}`}>
                        {ev.severity}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      <button
                        onClick={() => onSelectEvent(ev)}
                        className="px-2 py-1 text-slate-400 hover:text-cyan-300 hover:bg-slate-800 rounded transition-colors"
                        title="Inspect Payload & AI Reasoning"
                      >
                        <Eye className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={9} className="py-12 text-center text-slate-500 font-mono text-xs">
                    No matching events found. Run a scenario in the Attack Simulation Lab or adjust your filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Footer info */}
        <div className="px-4 py-3 bg-slate-900/60 border-t border-slate-800 flex items-center justify-between text-[11px] text-slate-400 font-mono">
          <span>Showing {events.length} captured events (Total in Database: {totalEvents})</span>
          <span>WebSockets Live Feed • Low-latency SOC stream</span>
        </div>
      </div>
    </div>
  );
}
