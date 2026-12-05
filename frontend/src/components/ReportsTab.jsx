import React, { useState } from 'react';
import {
  FileText,
  Download,
  RotateCw,
  CheckCircle2,
  Calendar,
  HardDrive,
  FileCheck,
  Shield,
  Layers,
  ArrowRight
} from 'lucide-react';

export default function ReportsTab({
  reports = [],
  onGenerateReport,
  isGenerating = false,
  stats
}) {
  const [downloadingFile, setDownloadingFile] = useState(null);

  const handleGenerate = async () => {
    try {
      await onGenerateReport();
    } catch (err) {
      alert(`Report generation failed: ${err.message}`);
    }
  };

  const handleDownload = (filename) => {
    setDownloadingFile(filename);
    const link = document.createElement('a');
    link.href = `/api/reports/download/${encodeURIComponent(filename)}`;
    link.setAttribute('download', filename);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => setDownloadingFile(null), 1000);
  };

  const formatBytes = (bytes) => {
    if (!bytes) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl font-mono font-bold text-slate-100 flex items-center space-x-2">
            <FileText className="w-5 h-5 text-cyan-400" />
            <span>AUTOMATED THREAT INTELLIGENCE & AUDIT REPORTS</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Dynamic executive PDF security audit reports populated directly from live honeypot database telemetry.
          </p>
        </div>

        {/* Generate Report Button */}
        <button
          onClick={handleGenerate}
          disabled={isGenerating}
          className="mt-3 md:mt-0 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-mono font-medium flex items-center space-x-2 shadow-glow-cyan transition-all disabled:opacity-50"
        >
          <RotateCw className={`w-3.5 h-3.5 ${isGenerating ? 'animate-spin' : ''}`} />
          <span>{isGenerating ? 'Compiling PDF Report...' : 'Generate New PDF Report'}</span>
        </button>
      </div>

      {/* Report Preview Summary Card */}
      <div className="p-5 rounded-xl bg-[#0c1424] border border-cyan-500/30 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Shield className="w-4 h-4 text-cyan-400" />
            <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
              Live Database Scope For Next Report
            </h2>
          </div>
          <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950 px-2 py-0.5 rounded border border-cyan-800">
            Real Database Record Ingestion
          </span>
        </div>

        <p className="text-xs text-slate-400 leading-relaxed">
          The generated PDF contains an official executive overview, full attack categorization breakdown, ML anomaly detection results, captured adversary command transcripts, and MITRE defensive guidance.
        </p>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono pt-2">
          <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
            <span className="text-[10px] text-slate-500 block">Total Captured Events</span>
            <span className="text-lg font-bold text-cyan-300">{stats?.total_attacks || 0}</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
            <span className="text-[10px] text-slate-500 block">Profiled Adversary IPs</span>
            <span className="text-lg font-bold text-blue-300">{stats?.unique_attacker_ips || 0}</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
            <span className="text-[10px] text-slate-500 block">Traced Commands</span>
            <span className="text-lg font-bold text-purple-300">{stats?.suspicious_commands_count || 0}</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
            <span className="text-[10px] text-slate-500 block">Critical Alerts</span>
            <span className="text-lg font-bold text-rose-400">{stats?.severity_counts?.Critical || 0}</span>
          </div>
        </div>
      </div>

      {/* Generated Reports List Table */}
      <div className="rounded-xl bg-[#0c1424] border border-slate-800 overflow-hidden shadow-md">
        <div className="p-4 bg-slate-900/80 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <HardDrive className="w-4 h-4 text-slate-400" />
            <h3 className="text-xs font-mono uppercase font-bold text-slate-200">
              Archived PDF Security Reports
            </h3>
          </div>
          <span className="text-[10px] font-mono text-slate-400">
            {reports.length} Reports Ready for Download
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-500">
                <th className="py-3 px-4">Filename</th>
                <th className="py-3 px-4">Generated Timestamp</th>
                <th className="py-3 px-4">File Size</th>
                <th className="py-3 px-4">Format</th>
                <th className="py-3 px-4 text-right">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-[11px]">
              {reports.length > 0 ? (
                reports.map((rep) => (
                  <tr key={rep.filename} className="hover:bg-slate-900/40 transition-colors">
                    <td className="py-3 px-4 text-cyan-300 font-semibold flex items-center space-x-2">
                      <FileCheck className="w-4 h-4 text-emerald-400 flex-shrink-0" />
                      <span className="truncate">{rep.filename}</span>
                    </td>
                    <td className="py-3 px-4 text-slate-400">
                      {new Date(rep.created_at * 1000).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-slate-300">
                      {formatBytes(rep.size_bytes)}
                    </td>
                    <td className="py-3 px-4">
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-rose-950/60 text-rose-300 border border-rose-800">
                        PDF (ReportLab)
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => handleDownload(rep.filename)}
                        disabled={downloadingFile === rep.filename}
                        className="px-3 py-1 bg-slate-800 hover:bg-cyan-600 hover:text-white text-slate-200 rounded border border-slate-700 transition-colors flex items-center space-x-1.5 ml-auto text-xs"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>Download</span>
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="py-12 text-center text-slate-500 text-xs">
                    No reports generated yet. Click "Generate New PDF Report" above to compile an executive audit.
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
