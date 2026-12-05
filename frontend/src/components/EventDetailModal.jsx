import React from 'react';
import { X, ShieldAlert, Terminal, AlertTriangle, Cpu, Clock, Globe, Hash } from 'lucide-react';

export default function EventDetailModal({ event, onClose }) {
  if (!event) return null;

  const severityColor = (sev) => {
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
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm animate-fadeIn">
      <div className="w-full max-w-2xl bg-[#0c1322] border border-cyan-500/30 rounded-xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 bg-slate-900/80 border-b border-slate-800">
          <div className="flex items-center space-x-3">
            <div className="p-2 rounded-lg bg-cyan-950/60 border border-cyan-700/60 text-cyan-400">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <h3 className="font-mono font-bold text-slate-100 text-sm">
                  SECURITY EVENT #{event.id}
                </h3>
                <span className={`text-[10px] font-mono px-2 py-0.5 rounded border uppercase font-bold ${severityColor(event.severity)}`}>
                  {event.severity}
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                  SCORE: {Math.round(event.threat_score)}/100
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-0.5">{event.category} - {event.service_name}</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-lg transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 overflow-y-auto space-y-5 text-xs text-slate-300">
          {/* Metadata Grid */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 bg-slate-950/60 p-4 rounded-lg border border-slate-800/80">
            <div>
              <span className="text-[10px] text-slate-500 uppercase font-mono block">Attacker IP</span>
              <span className="font-mono font-semibold text-cyan-300">{event.source_ip}</span>
            </div>
            <div>
              <span className="text-[10px] text-slate-500 uppercase font-mono block">Service / Port</span>
              <span className="font-mono font-medium text-slate-200">{event.service_name} ({event.destination_port})</span>
            </div>
            <div>
              <span className="text-[10px] text-slate-500 uppercase font-mono block">Protocol</span>
              <span className="font-mono font-medium text-slate-200">{event.protocol}</span>
            </div>
            <div>
              <span className="text-[10px] text-slate-500 uppercase font-mono block">Captured At</span>
              <span className="font-mono text-slate-400 text-[11px]">{new Date(event.timestamp).toLocaleString()}</span>
            </div>
          </div>

          {/* Credentials / Target info */}
          {(event.requested_username || event.password_hash) && (
            <div className="bg-slate-900/60 p-4 rounded-lg border border-slate-800">
              <h4 className="text-[11px] font-mono uppercase tracking-wider text-slate-400 font-bold mb-2 flex items-center space-x-1.5">
                <Hash className="w-3.5 h-3.5 text-amber-400" />
                <span>Captured Authentication Attempt</span>
              </h4>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 font-mono">
                <div>
                  <span className="text-[10px] text-slate-500 block">Requested Username</span>
                  <span className="text-amber-300 font-semibold">{event.requested_username || 'N/A'}</span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-500 block">Credential Security (SHA-256 Digest)</span>
                  <span className="text-slate-400 text-[10px] break-all">{event.password_hash || 'Masked / No Password'}</span>
                </div>
              </div>
            </div>
          )}

          {/* Shell Command or Payload */}
          {(event.command_executed || event.raw_payload) && (
            <div className="bg-slate-950 rounded-lg border border-slate-800 overflow-hidden">
              <div className="px-4 py-2 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
                <span className="text-[11px] font-mono uppercase text-slate-400 font-bold flex items-center space-x-1.5">
                  <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                  <span>{event.command_executed ? 'Simulated Shell Command' : 'Raw Captured Payload'}</span>
                </span>
                <span className="text-[10px] text-slate-500 font-mono">Isolated Honeypot Sandbox</span>
              </div>
              <pre className="p-4 font-mono text-xs text-emerald-300 overflow-x-auto whitespace-pre-wrap bg-[#050811]">
                {event.command_executed || event.raw_payload}
              </pre>
            </div>
          )}

          {/* AI & Rule Detection Analysis */}
          <div className="bg-slate-900/60 p-4 rounded-lg border border-slate-800 space-y-3">
            <h4 className="text-[11px] font-mono uppercase tracking-wider text-slate-400 font-bold flex items-center space-x-1.5">
              <Cpu className="w-3.5 h-3.5 text-cyan-400" />
              <span>AI Detection Reasoning & Threat Scoring</span>
            </h4>
            <div className="flex flex-wrap gap-2 text-[11px]">
              <div className="px-2.5 py-1 rounded bg-slate-800/80 border border-slate-700">
                <span className="text-slate-400">Method: </span>
                <span className="text-cyan-300 font-semibold">{event.detection_method}</span>
              </div>
              <div className="px-2.5 py-1 rounded bg-slate-800/80 border border-slate-700">
                <span className="text-slate-400">Anomaly Detection: </span>
                <span className={event.is_anomaly ? 'text-rose-400 font-bold' : 'text-slate-300'}>
                  {event.is_anomaly ? `ANOMALOUS (Score: ${Math.round(event.anomaly_score * 100)}%)` : 'Normal Baseline'}
                </span>
              </div>
            </div>

            {event.reasons && event.reasons.length > 0 && (
              <div className="mt-2 space-y-1">
                <span className="text-[10px] text-slate-500 font-mono uppercase block">Detection Factors:</span>
                <ul className="list-disc list-inside space-y-1 text-slate-300 pl-1">
                  {event.reasons.map((r, i) => (
                    <li key={i} className="text-[11px] leading-relaxed">{r}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </div>

        {/* Footer */}
        <div className="px-6 py-3 bg-slate-900/90 border-t border-slate-800 flex justify-end">
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded-lg transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
