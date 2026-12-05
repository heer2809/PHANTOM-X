import React, { useState } from 'react';
import {
  Settings,
  Server,
  Database,
  FileCode,
  ShieldCheck,
  RotateCw,
  Terminal,
  Cpu,
  Trash2,
  HardDrive,
  Info
} from 'lucide-react';

export default function SettingsTab({
  honeypots = [],
  onClearEvents,
  onSeedDemoData,
  isSeeding = false
}) {
  const [clearing, setClearing] = useState(false);

  const handleClear = async () => {
    if (window.confirm("Are you sure you want to clear all recorded attack events from the database? This cannot be undone.")) {
      setClearing(true);
      try {
        await onClearEvents();
      } catch (err) {
        alert(err.message);
      } finally {
        setClearing(false);
      }
    }
  };

  const portBindings = [
    { service: 'SSH Honeypot (OpenSSH 8.9p1)', port: 2222, proto: 'TCP / SSH', desc: 'Secure shell emulation, dictionary honeypot' },
    { service: 'Telnet Decoy', port: 2323, proto: 'TCP / Telnet', desc: 'Insecure Telnet banner, legacy credentials honeypot' },
    { service: 'HTTP Web Admin Portal', port: 8080, proto: 'TCP / HTTP', desc: 'Vulnerable web administration panel, directory traversal' },
    { service: 'IoT MQTT Device Broker', port: 1883, proto: 'TCP / MQTT', desc: 'HikVision camera, MikroTik router, Siemens PLC' },
    { service: 'Fake Database Honeypot', port: 3306, proto: 'TCP / MySQL', desc: 'Synthetic database login handshake and enumeration' },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl font-mono font-bold text-slate-100 flex items-center space-x-2">
            <Settings className="w-5 h-5 text-cyan-400" />
            <span>SYSTEM CONFIGURATION & DIAGNOSTICS</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Environment specifications, network listener assignments, isolation guarantees, and database controls.
          </p>
        </div>
      </div>

      {/* Environment Specification Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl bg-[#0c1424] border border-slate-800 space-y-1 font-mono text-xs">
          <span className="text-[10px] text-slate-500 uppercase block">Platform Version</span>
          <span className="text-sm font-bold text-cyan-300">PHANTOM-X v1.0.0</span>
          <p className="text-[10px] text-slate-500 font-sans mt-1">AI Adaptive Cyber Deception</p>
        </div>
        <div className="p-4 rounded-xl bg-[#0c1424] border border-slate-800 space-y-1 font-mono text-xs">
          <span className="text-[10px] text-slate-500 uppercase block">Backend Architecture</span>
          <span className="text-sm font-bold text-slate-200">FastAPI & Python 3.11+</span>
          <p className="text-[10px] text-slate-500 font-sans mt-1">Asynchronous REST & WebSockets</p>
        </div>
        <div className="p-4 rounded-xl bg-[#0c1424] border border-slate-800 space-y-1 font-mono text-xs">
          <span className="text-[10px] text-slate-500 uppercase block">AI/ML Framework</span>
          <span className="text-sm font-bold text-purple-300">Scikit-Learn 1.4+</span>
          <p className="text-[10px] text-slate-500 font-sans mt-1">Random Forest + Isolation Forest</p>
        </div>
        <div className="p-4 rounded-xl bg-[#0c1424] border border-slate-800 space-y-1 font-mono text-xs">
          <span className="text-[10px] text-slate-500 uppercase block">Database Store</span>
          <span className="text-sm font-bold text-amber-300">SQLite + SQLAlchemy ORM</span>
          <p className="text-[10px] text-slate-500 font-sans mt-1">Threadsafe connection pooling</p>
        </div>
      </div>

      {/* Network Port Bindings Table */}
      <div className="p-5 rounded-xl bg-[#0c1424] border border-slate-800 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Server className="w-4 h-4 text-cyan-400" />
            <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
              Active Network Listener Port Bindings
            </h2>
          </div>
          <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950 px-2 py-0.5 rounded border border-cyan-800">
            0.0.0.0 / Local Loopback
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-500">
                <th className="py-2.5 px-3">Service Name</th>
                <th className="py-2.5 px-3">Listening Port</th>
                <th className="py-2.5 px-3">Protocol / Transport</th>
                <th className="py-2.5 px-3">Deception Specification</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-[11px]">
              {portBindings.map((bind, i) => (
                <tr key={i} className="hover:bg-slate-900/40">
                  <td className="py-2.5 px-3 font-semibold text-slate-200">
                    {bind.service}
                  </td>
                  <td className="py-2.5 px-3 text-cyan-300 font-bold">
                    :{bind.port}
                  </td>
                  <td className="py-2.5 px-3 text-slate-400">
                    {bind.proto}
                  </td>
                  <td className="py-2.5 px-3 text-slate-400 font-sans text-xs">
                    {bind.desc}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Safety & Isolation Guarantees */}
      <div className="p-5 rounded-xl bg-[#0c1424] border border-emerald-500/30 space-y-3">
        <div className="flex items-center space-x-2">
          <ShieldCheck className="w-5 h-5 text-emerald-400" />
          <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
            Enterprise Security & Sandbox Isolation Guarantees
          </h2>
        </div>

        <ul className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs text-slate-300">
          <li className="p-3 rounded bg-slate-900/60 border border-slate-800 space-y-1">
            <span className="font-mono text-cyan-400 font-bold block">1. Zero Host Command Execution:</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Attacker shell inputs are evaluated strictly within an isolated Python regex & NLP parser. No commands are ever passed to `os.system()` or `subprocess.Popen()`.
            </p>
          </li>
          <li className="p-3 rounded bg-slate-900/60 border border-slate-800 space-y-1">
            <span className="font-mono text-cyan-400 font-bold block">2. Safe Credential Hashing:</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Plaintext passwords entered during brute-force simulations are instantly hashed via SHA-256 before database insertion to prevent credential leakage.
            </p>
          </li>
          <li className="p-3 rounded bg-slate-900/60 border border-slate-800 space-y-1">
            <span className="font-mono text-cyan-400 font-bold block">3. Loopback Traffic Confining:</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Simulation engines are restricted to synthetic IP headers directed strictly to `127.0.0.1` sockets. External subnets are completely unroutable.
            </p>
          </li>
          <li className="p-3 rounded bg-slate-900/60 border border-slate-800 space-y-1">
            <span className="font-mono text-cyan-400 font-bold block">4. Synthetic Honeynet Decoy Files:</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Simulated endpoints return hardcoded synthetic `/etc/passwd` and mock IoT payloads. Real host filesystem structures are never exposed.
            </p>
          </li>
        </ul>
      </div>

      {/* Database Maintenance Controls */}
      <div className="p-5 rounded-xl bg-[#0c1424] border border-slate-800 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Database className="w-4 h-4 text-rose-400" />
            <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
              Database Maintenance & Reset Operations
            </h2>
          </div>
          <span className="text-[10px] font-mono text-slate-500">SQLite Engine</span>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 p-4 bg-slate-950 rounded-lg border border-slate-800">
          <div>
            <span className="text-xs font-bold text-slate-200 font-mono block">Clear All Event Logs</span>
            <p className="text-[11px] text-slate-400">
              Purges all historical attack events while keeping trained AI models and deception profiles intact.
            </p>
          </div>

          <button
            onClick={handleClear}
            disabled={clearing}
            className="px-4 py-2 bg-rose-600/20 hover:bg-rose-600/30 text-rose-300 border border-rose-500/40 rounded-lg text-xs font-mono font-medium flex items-center space-x-1.5 transition-all disabled:opacity-50"
          >
            <Trash2 className="w-3.5 h-3.5 text-rose-400" />
            <span>{clearing ? 'Clearing Database...' : 'Purge All Events'}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
