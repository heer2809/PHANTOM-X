import React from 'react';
import { Shield, Radio, Bell, Download, RefreshCw, Zap, Server } from 'lucide-react';

export default function Navbar({
  activeHoneypotsCount = 5,
  totalHoneypotsCount = 5,
  isWsConnected = false,
  onQuickSimulate,
  onGenerateReport,
  unreadAlertsCount = 0,
  onRefreshData,
  isRefreshing = false
}) {
  return (
    <header className="h-16 bg-[#0a1120]/90 backdrop-blur-md border-b border-slate-800/80 px-6 flex items-center justify-between sticky top-0 z-40">
      {/* Brand Logo & Subtitle */}
      <div className="flex items-center space-x-3">
        <div className="relative flex items-center justify-center w-10 h-10 rounded-lg bg-gradient-to-br from-cyan-500/20 to-blue-600/30 border border-cyan-500/40 shadow-glow-cyan">
          <Shield className="w-5 h-5 text-cyan-400" />
          <div className="absolute -top-1 -right-1 w-2.5 h-2.5 bg-emerald-400 rounded-full animate-ping" />
          <div className="absolute -top-1 -right-1 w-2.5 h-2.5 bg-emerald-500 rounded-full" />
        </div>
        <div>
          <div className="flex items-center space-x-2">
            <span className="font-mono font-extrabold text-xl tracking-wider text-transparent bg-clip-text bg-gradient-to-r from-cyan-400 via-sky-300 to-indigo-300">
              PHANTOM-X
            </span>
            <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-semibold tracking-widest">
              v1.0 SOC
            </span>
          </div>
          <p className="text-[11px] text-slate-400 tracking-wide">
            Adaptive Cyber Deception & AI Threat Intelligence
          </p>
        </div>
      </div>

      {/* Center Status Indicators */}
      <div className="hidden lg:flex items-center space-x-6">
        {/* Honeypots Active */}
        <div className="flex items-center space-x-2 bg-slate-900/60 border border-slate-800 px-3 py-1.5 rounded-md">
          <Server className="w-3.5 h-3.5 text-cyan-400" />
          <span className="text-xs text-slate-400">Decoys:</span>
          <span className="text-xs font-mono font-semibold text-cyan-300">
            {activeHoneypotsCount}/{totalHoneypotsCount} ACTIVE
          </span>
        </div>

        {/* WebSocket Live Status */}
        <div className="flex items-center space-x-2 bg-slate-900/60 border border-slate-800 px-3 py-1.5 rounded-md">
          <div className="relative flex items-center justify-center">
            <div className={`w-2 h-2 rounded-full ${isWsConnected ? 'bg-emerald-400' : 'bg-rose-500'}`} />
            {isWsConnected && (
              <div className="absolute w-4 h-4 rounded-full bg-emerald-400/30 animate-ping" />
            )}
          </div>
          <span className="text-xs font-mono tracking-wide text-slate-300">
            {isWsConnected ? 'TELEMETRY LIVE' : 'WS RECONNECTING'}
          </span>
        </div>

        {/* SOC Threat Level */}
        <div className="flex items-center space-x-2 bg-slate-900/60 border border-slate-800 px-3 py-1.5 rounded-md">
          <span className="text-xs text-slate-400">SOC Posture:</span>
          <span className="text-xs font-semibold px-2 py-0.5 rounded bg-emerald-950/80 text-emerald-400 border border-emerald-800/60">
            DEFCON 4 (MONITORED)
          </span>
        </div>
      </div>

      {/* Right Controls & Profile */}
      <div className="flex items-center space-x-3">
        {/* Refresh button */}
        <button
          onClick={onRefreshData}
          title="Refresh All Telemetry"
          className="p-2 text-slate-400 hover:text-cyan-300 hover:bg-slate-800/80 rounded-md transition-colors"
        >
          <RefreshCw className={`w-4 h-4 ${isRefreshing ? 'animate-spin text-cyan-400' : ''}`} />
        </button>

        {/* Quick Simulation trigger */}
        <button
          onClick={onQuickSimulate}
          className="hidden sm:flex items-center space-x-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-gradient-to-r from-amber-600/30 to-orange-600/30 text-amber-300 border border-amber-500/40 hover:bg-amber-600/40 transition-all shadow-sm"
        >
          <Zap className="w-3.5 h-3.5 text-amber-400" />
          <span>Simulate Attack</span>
        </button>

        {/* Quick Report Download */}
        <button
          onClick={onGenerateReport}
          className="hidden sm:flex items-center space-x-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-gradient-to-r from-cyan-600/30 to-blue-600/30 text-cyan-200 border border-cyan-500/40 hover:bg-cyan-600/40 transition-all shadow-sm"
        >
          <Download className="w-3.5 h-3.5 text-cyan-400" />
          <span>Export PDF</span>
        </button>

        {/* Notifications */}
        <div className="relative">
          <button className="p-2 text-slate-400 hover:text-slate-200 hover:bg-slate-800/80 rounded-md transition-colors relative">
            <Bell className="w-4 h-4" />
            {unreadAlertsCount > 0 && (
              <span className="absolute top-1 right-1 px-1 min-w-[16px] h-4 bg-rose-500 text-[10px] font-bold text-white rounded-full flex items-center justify-center animate-pulse">
                {unreadAlertsCount > 9 ? '9+' : unreadAlertsCount}
              </span>
            )}
          </button>
        </div>

        {/* User Badge */}
        <div className="flex items-center space-x-2 pl-2 border-l border-slate-800">
          <div className="w-7 h-7 rounded-full bg-cyan-900/60 border border-cyan-500/50 flex items-center justify-center text-xs font-mono text-cyan-300 font-bold">
            AX
          </div>
          <div className="hidden xl:block text-left">
            <p className="text-xs font-medium text-slate-200 leading-tight">SOC Officer</p>
            <p className="text-[10px] text-cyan-400 font-mono">SecOps Lab</p>
          </div>
        </div>
      </div>
    </header>
  );
}
