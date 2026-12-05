import React, { useState } from 'react';
import {
  ShieldAlert,
  Users,
  Server,
  Terminal,
  AlertTriangle,
  Flame,
  Globe,
  TrendingUp,
  Activity,
  ArrowUpRight,
  Eye
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  Legend
} from 'recharts';

export default function OverviewTab({ stats, recentEvents = [], onSelectEvent, onSwitchTab }) {
  const [selectedGeo, setSelectedGeo] = useState(null);

  // Fallback defaults if stats are still loading
  const totalAttacks = stats?.total_attacks || 0;
  const uniqueIps = stats?.unique_attacker_ips || 0;
  const activeHoneypots = stats?.active_honeypots_count || 0;
  const totalHoneypots = stats?.total_honeypots_count || 5;
  const suspiciousCommands = stats?.suspicious_commands_count || 0;
  const severityCounts = stats?.severity_counts || { Low: 0, Medium: 0, High: 0, Critical: 0 };
  const attackCategories = stats?.attack_categories || {};

  // Formatted data for PieChart
  const pieColors = ['#00f0ff', '#3b82f6', '#a855f7', '#f97316', '#ef4444', '#10b981', '#eab308'];
  const categoryData = Object.entries(attackCategories).map(([name, value]) => ({
    name,
    value,
  }));

  // Activity Timeline mock/actual data
  const timelineData = stats?.timeline_hourly || [
    { time: '10:00', attacks: 2, severity_high: 0 },
    { time: '11:00', attacks: 5, severity_high: 1 },
    { time: '12:00', attacks: 12, severity_high: 3 },
    { time: '13:00', attacks: 8, severity_high: 2 },
    { time: '14:00', attacks: 18, severity_high: 6 },
    { time: '15:00', attacks: 14, severity_high: 4 },
  ];

  // Honeypot engagement bar chart data
  const honeypotEngagement = stats?.honeypot_breakdown || [
    { name: 'SSH Honeypot', count: 14, port: 2222 },
    { name: 'HTTP Honeypot', count: 9, port: 8080 },
    { name: 'IoT MQTT', count: 7, port: 1883 },
    { name: 'Fake Database', count: 6, port: 3306 },
    { name: 'Telnet Decoy', count: 4, port: 2323 },
  ];

  // Simulated Geo IP distribution clusters
  const geoClusters = [
    { region: 'East Asia (Synthetic Route)', count: Math.ceil(uniqueIps * 0.35) || 3, risk: 'High', flag: '🌏' },
    { region: 'North America (Synthetic Route)', count: Math.ceil(uniqueIps * 0.28) || 2, risk: 'Medium', flag: '🌎' },
    { region: 'Eastern Europe (Synthetic Route)', count: Math.ceil(uniqueIps * 0.22) || 2, risk: 'Critical', flag: '🌍' },
    { region: 'Western Europe (Synthetic Route)', count: Math.ceil(uniqueIps * 0.15) || 1, risk: 'Low', flag: '🇪🇺' },
  ];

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

  return (
    <div className="space-y-6">
      {/* Top Banner / Headline */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl font-mono font-bold text-slate-100 flex items-center space-x-2">
            <span>SECURITY OPERATIONS CENTER</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-sans font-medium">
              Real-Time Cyber Deception Telemetry
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Autonomous threat detection, attack pattern classification, and adaptive honeypot response network.
          </p>
        </div>

        <div className="mt-3 md:mt-0 flex items-center space-x-3 text-xs">
          <button
            onClick={() => onSwitchTab('simulation')}
            className="px-3.5 py-1.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-medium shadow-glow-cyan flex items-center space-x-1.5 transition-all"
          >
            <span>Launch Attack Simulation</span>
            <ArrowUpRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Metric Stat Cards Grid */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3.5">
        {/* Total Attacks */}
        <div className="p-4 rounded-xl bg-[#0c1424] border border-slate-800/80 hover:border-cyan-500/40 transition-all shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider font-semibold">Total Attacks</span>
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-slate-100">{totalAttacks}</div>
          <p className="text-[10px] text-cyan-400/90 mt-1 font-mono">100% Captured in Decoy</p>
        </div>

        {/* Unique Attacker IPs */}
        <div className="p-4 rounded-xl bg-[#0c1424] border border-slate-800/80 hover:border-cyan-500/40 transition-all shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider font-semibold">Unique IPs</span>
            <Users className="w-4 h-4 text-blue-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-slate-100">{uniqueIps}</div>
          <p className="text-[10px] text-blue-400 mt-1 font-mono">Profiled in Database</p>
        </div>

        {/* Active Honeypots */}
        <div className="p-4 rounded-xl bg-[#0c1424] border border-slate-800/80 hover:border-cyan-500/40 transition-all shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider font-semibold">Active Decoys</span>
            <Server className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-slate-100">
            {activeHoneypots} <span className="text-xs text-slate-500 font-normal">/ {totalHoneypots}</span>
          </div>
          <p className="text-[10px] text-emerald-400 mt-1 font-mono">Listening on Ports</p>
        </div>

        {/* Suspicious Commands */}
        <div className="p-4 rounded-xl bg-[#0c1424] border border-slate-800/80 hover:border-cyan-500/40 transition-all shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider font-semibold">Commands Traced</span>
            <Terminal className="w-4 h-4 text-purple-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-slate-100">{suspiciousCommands}</div>
          <p className="text-[10px] text-purple-400 mt-1 font-mono">NLP & MITRE Analyzed</p>
        </div>

        {/* Critical & High Alerts */}
        <div className="p-4 rounded-xl bg-[#0c1424] border border-slate-800/80 hover:border-rose-500/40 transition-all shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider font-semibold">Critical Threats</span>
            <Flame className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-rose-400">{severityCounts.Critical || 0}</div>
          <p className="text-[10px] text-slate-400 mt-1 font-mono">High: {severityCounts.High || 0} alerts</p>
        </div>

        {/* Anomaly Detection */}
        <div className="p-4 rounded-xl bg-[#0c1424] border border-slate-800/80 hover:border-amber-500/40 transition-all shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider font-semibold">ML Anomalies</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-amber-400">
            {stats?.anomaly_count || Math.round(totalAttacks * 0.15) || 0}
          </div>
          <p className="text-[10px] text-amber-400/90 mt-1 font-mono">Isolation Forest</p>
        </div>
      </div>

      {/* Main Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Attack Frequency Timeline */}
        <div className="lg:col-span-2 p-5 rounded-xl bg-[#0c1424] border border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center space-x-2">
              <TrendingUp className="w-4 h-4 text-cyan-400" />
              <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
                Attack Frequency & Intensity Timeline
              </h2>
            </div>
            <span className="text-[11px] font-mono text-slate-400">Real-Time Aggregation</span>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timelineData}>
                <defs>
                  <linearGradient id="colorAttacks" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#00f0ff" stopOpacity={0.4}/>
                    <stop offset="95%" stopColor="#00f0ff" stopOpacity={0.0}/>
                  </linearGradient>
                  <linearGradient id="colorCritical" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.5}/>
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0.0}/>
                  </linearGradient>
                </defs>
                <XAxis dataKey="time" stroke="#475569" fontSize={11} tickLine={false} />
                <YAxis stroke="#475569" fontSize={11} tickLine={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#090e1a', borderColor: '#1e293b', borderRadius: '8px', fontSize: '11px' }}
                />
                <Area type="monotone" dataKey="attacks" stroke="#00f0ff" strokeWidth={2} fillOpacity={1} fill="url(#colorAttacks)" name="Captured Attempts" />
                <Area type="monotone" dataKey="severity_high" stroke="#ef4444" strokeWidth={2} fillOpacity={1} fill="url(#colorCritical)" name="High/Critical Severity" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Attack Distribution Donut */}
        <div className="p-5 rounded-xl bg-[#0c1424] border border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-2">
            <div className="flex items-center space-x-2">
              <Activity className="w-4 h-4 text-purple-400" />
              <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
                Attack Category Distribution
              </h2>
            </div>
          </div>

          <div className="h-52 w-full flex items-center justify-center">
            {categoryData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={categoryData}
                    cx="50%"
                    cy="50%"
                    innerRadius={50}
                    outerRadius={80}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {categoryData.map((_, index) => (
                      <Cell key={`cell-${index}`} fill={pieColors[index % pieColors.length]} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: '#090e1a', borderColor: '#1e293b', borderRadius: '8px', fontSize: '11px' }}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="text-xs text-slate-500 font-mono text-center">
                No attack data captured yet. Run a simulation to populate.
              </div>
            )}
          </div>

          {/* Legend */}
          <div className="grid grid-cols-2 gap-2 mt-2 pt-3 border-t border-slate-800/80 text-[10px]">
            {categoryData.slice(0, 4).map((cat, idx) => (
              <div key={idx} className="flex items-center space-x-1.5 truncate">
                <span className="w-2 h-2 rounded-full flex-shrink-0" style={{ backgroundColor: pieColors[idx % pieColors.length] }} />
                <span className="text-slate-400 truncate">{cat.name}:</span>
                <span className="font-mono font-semibold text-slate-200">{cat.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Second Row: Honeypot Engagement & Geographic Visualization */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Honeypot Engagement Breakdown */}
        <div className="lg:col-span-2 p-5 rounded-xl bg-[#0c1424] border border-slate-800">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center space-x-2">
              <Server className="w-4 h-4 text-emerald-400" />
              <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
                Decoy Engagement By Honeypot Service
              </h2>
            </div>
            <span className="text-[11px] font-mono text-slate-400">Total Interactions per Port</span>
          </div>

          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={honeypotEngagement} layout="vertical" margin={{ left: 20, right: 20, top: 10, bottom: 10 }}>
                <XAxis type="number" stroke="#475569" fontSize={11} />
                <YAxis dataKey="name" type="category" stroke="#94a3b8" fontSize={11} width={130} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#090e1a', borderColor: '#1e293b', borderRadius: '8px', fontSize: '11px' }}
                />
                <Bar dataKey="count" fill="#00f0ff" radius={[0, 4, 4, 0]} name="Interactions Captured" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Geographic IP Visualizer */}
        <div className="p-5 rounded-xl bg-[#0c1424] border border-slate-800 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center space-x-2">
                <Globe className="w-4 h-4 text-cyan-400" />
                <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
                  Simulated Threat Origins
                </h2>
              </div>
              <span className="text-[10px] font-mono text-slate-500 uppercase">Subnet Clusters</span>
            </div>

            <p className="text-xs text-slate-400 mb-4 leading-relaxed">
              Attacker IP ranges categorized by origin cluster for traffic analysis and subnet threat scoring.
            </p>

            <div className="space-y-2.5">
              {geoClusters.map((cluster, i) => (
                <div
                  key={i}
                  className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800/80 flex items-center justify-between hover:border-slate-700 transition-all"
                >
                  <div className="flex items-center space-x-2.5">
                    <span className="text-base">{cluster.flag}</span>
                    <div>
                      <span className="text-xs text-slate-200 font-medium block">{cluster.region}</span>
                      <span className="text-[10px] text-slate-400 font-mono">{cluster.count} unique IPs</span>
                    </div>
                  </div>
                  <span className={`text-[10px] font-mono px-2 py-0.5 rounded border uppercase font-bold ${
                    cluster.risk === 'Critical' ? 'text-rose-400 bg-rose-950/60 border-rose-800' :
                    cluster.risk === 'High' ? 'text-orange-400 bg-orange-950/60 border-orange-800' :
                    'text-cyan-400 bg-cyan-950/60 border-cyan-800'
                  }`}>
                    {cluster.risk}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="pt-3 border-t border-slate-800/80 text-[10px] text-slate-500 font-mono">
            Origin resolution uses synthetic IP subnet mappings for safe offline lab operation.
          </div>
        </div>
      </div>

      {/* Recent Security Events Table */}
      <div className="p-5 rounded-xl bg-[#0c1424] border border-slate-800">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center space-x-2">
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
            <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
              Recent Cyber Deception Events
            </h2>
          </div>
          <button
            onClick={() => onSwitchTab('monitoring')}
            className="text-xs font-mono text-cyan-400 hover:text-cyan-300 flex items-center space-x-1"
          >
            <span>View All in Live Monitor</span>
            <ArrowUpRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] font-mono uppercase text-slate-400">
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Attacker IP</th>
                <th className="py-2.5 px-3">Target Service</th>
                <th className="py-2.5 px-3">Category</th>
                <th className="py-2.5 px-3">Captured Payload / Cmd</th>
                <th className="py-2.5 px-3">Threat Score</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {recentEvents.length > 0 ? (
                recentEvents.slice(0, 7).map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-900/40 transition-colors">
                    <td className="py-2.5 px-3 font-mono text-slate-400 text-[11px] whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2.5 px-3 font-mono font-semibold text-cyan-300 whitespace-nowrap">
                      {ev.source_ip}
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                      {ev.service_name} <span className="text-[10px] text-slate-500 font-mono">({ev.destination_port})</span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                      {ev.category}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-emerald-300/90 text-[11px] max-w-[200px] truncate">
                      {ev.command_executed || ev.requested_username || ev.raw_payload || 'Handshake'}
                    </td>
                    <td className="py-2.5 px-3 font-mono font-semibold text-slate-200 whitespace-nowrap">
                      {Math.round(ev.threat_score)} / 100
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className={`text-[10px] font-mono px-2 py-0.5 rounded border uppercase font-bold ${severityBadgeClass(ev.severity)}`}>
                        {ev.severity}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      <button
                        onClick={() => onSelectEvent(ev)}
                        className="px-2 py-1 text-slate-400 hover:text-cyan-300 hover:bg-slate-800 rounded transition-colors"
                        title="Inspect Event"
                      >
                        <Eye className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500 font-mono text-xs">
                    No security events captured yet. Launch an attack in the Simulation Lab to inspect live activity.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
