import React from 'react';
import {
  LayoutDashboard,
  ShieldAlert,
  Zap,
  Activity,
  Cpu,
  Workflow,
  Users,
  Crosshair,
  FileText,
  Settings,
  ChevronRight
} from 'lucide-react';

export default function Sidebar({ activeTab, onSelectTab, counts = {} }) {
  const menuItems = [
    { id: 'overview', label: 'Security Dashboard', icon: LayoutDashboard },
    { id: 'honeypots', label: 'Honeypot Management', icon: ShieldAlert, badge: counts.activeHoneypots },
    { id: 'simulation', label: 'Attack Simulation Lab', icon: Zap },
    { id: 'monitoring', label: 'Live Monitoring', icon: Activity, badge: counts.liveEvents, badgeColor: 'bg-cyan-500/20 text-cyan-400' },
    { id: 'ai', label: 'AI Threat Detection', icon: Cpu },
    { id: 'adaptive', label: 'Adaptive Engine', icon: Workflow },
    { id: 'attackers', label: 'Attacker Profiles', icon: Users, badge: counts.attackersCount },
    { id: 'threat_intel', label: 'Threat Intelligence', icon: Crosshair },
    { id: 'reports', label: 'Automated Reports', icon: FileText },
    { id: 'settings', label: 'Settings & Logs', icon: Settings },
  ];

  return (
    <aside className="w-64 bg-[#0a1120] border-r border-slate-800/80 flex flex-col justify-between select-none">
      <div className="py-4">
        <div className="px-5 mb-3">
          <p className="text-[10px] font-mono uppercase tracking-wider text-slate-500 font-bold">
            Navigation Modules
          </p>
        </div>

        <nav className="space-y-1 px-3">
          {menuItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;

            return (
              <button
                key={item.id}
                onClick={() => onSelectTab(item.id)}
                className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-lg text-xs font-medium transition-all group ${
                  isActive
                    ? 'bg-gradient-to-r from-cyan-950/60 to-slate-900 text-cyan-300 border border-cyan-800/60 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/60'
                }`}
              >
                <div className="flex items-center space-x-3">
                  <Icon
                    className={`w-4 h-4 transition-colors ${
                      isActive ? 'text-cyan-400' : 'text-slate-500 group-hover:text-slate-300'
                    }`}
                  />
                  <span>{item.label}</span>
                </div>

                <div className="flex items-center space-x-1.5">
                  {item.badge !== undefined && item.badge > 0 && (
                    <span
                      className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                        item.badgeColor || 'bg-slate-800 text-slate-300'
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                  {isActive && <ChevronRight className="w-3.5 h-3.5 text-cyan-400" />}
                </div>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Lab Environment info card */}
      <div className="p-4 m-3 rounded-lg bg-slate-900/80 border border-slate-800 text-[11px]">
        <div className="flex items-center justify-between text-slate-400 mb-1.5">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500 font-bold">
            Lab Isolation
          </span>
          <span className="w-2 h-2 rounded-full bg-emerald-400" />
        </div>
        <p className="text-slate-300 text-xs font-medium">Local Sandbox Active</p>
        <p className="text-slate-500 text-[10px] mt-0.5">
          Honeynet isolated to localhost sockets. No external probing allowed.
        </p>
      </div>
    </aside>
  );
}
