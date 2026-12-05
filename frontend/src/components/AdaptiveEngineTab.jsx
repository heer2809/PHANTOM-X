import React, { useState } from 'react';
import {
  Workflow,
  Shield,
  Layers,
  ArrowRight,
  Settings,
  Sparkles,
  CheckCircle2,
  Lock,
  Clock,
  Eye,
  Sliders
} from 'lucide-react';

export default function AdaptiveEngineTab({
  profiles = [],
  presets = {},
  onUpdateProfile,
  isUpdating = false
}) {
  const [selectedService, setSelectedService] = useState('SSH Honeypot');
  const [activeProfileLevel, setActiveProfileLevel] = useState('Basic');
  const [delayMs, setDelayMs] = useState(50);
  const [fakeTokens, setFakeTokens] = useState(false);

  const adaptiveRules = [
    {
      trigger: 'SSH Brute-Force Spike (≥3 auth failures in 60s)',
      action: 'Escalate to Advanced Profile: Introduce 400ms tarpit delay + synthetic restricted shell to slow dictionary tools.',
      target: 'SSH Honeypot',
      active: true
    },
    {
      trigger: 'HTTP Web Directory Traversal / Probe',
      action: 'Expose synthetic decoy routes (`/admin/config.php`, `.env`, `/backup.tar.gz`) containing synthetic honeytokens.',
      target: 'HTTP Honeypot',
      active: true
    },
    {
      trigger: 'IoT MQTT Subnet Enumeration',
      action: 'Broadcast simulated camera snapshots and PLC sensor telemetry to bait intruder into deeper interactions.',
      target: 'IoT Device Honeypot',
      active: true
    },
    {
      trigger: 'High Risk Attacker Detected (Threat Score > 75)',
      action: 'Elevate logging granularity to forensic level, flag IP subnet, and generate critical SOC notification.',
      target: 'All Decoy Services',
      active: true
    },
  ];

  const profileLevels = [
    {
      name: 'Basic',
      description: 'Standard network service emulation with baseline protocol banners and immediate response times.',
      tarpit: '0 – 50ms',
      canaries: 'Disabled',
      color: 'border-slate-800 text-slate-300'
    },
    {
      name: 'Intermediate',
      description: 'Tarpit delays introduced to throttle automated fuzzers and scanners. Synthetic directory structures exposed.',
      tarpit: '200 – 400ms',
      canaries: 'Simulated Routes',
      color: 'border-amber-500/50 text-amber-300'
    },
    {
      name: 'Advanced',
      description: 'Maximum deception profile. High-interaction emulation, deceptive fake secrets/tokens, and detailed forensic command logging.',
      tarpit: '600 – 1200ms',
      canaries: 'Active Honeytokens',
      color: 'border-cyan-500/50 text-cyan-300 shadow-glow-cyan'
    },
  ];

  const handleApplyOverride = async (serviceName, level) => {
    try {
      await onUpdateProfile(serviceName, level, level === 'Advanced' ? 600 : (level === 'Intermediate' ? 250 : 50), level === 'Advanced');
    } catch (err) {
      alert(`Failed to update profile: ${err.message}`);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl font-mono font-bold text-slate-100 flex items-center space-x-2">
            <Workflow className="w-5 h-5 text-cyan-400" />
            <span>ADAPTIVE CYBER DECEPTION ENGINE</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Dynamic defense orchestration modifying honeypot interaction depth and tarpit latency based on attacker behavior.
          </p>
        </div>

        <div className="mt-3 md:mt-0 flex items-center space-x-2 text-xs font-mono">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
          <span className="text-emerald-400 font-semibold">Autonomous Adaptation Active</span>
        </div>
      </div>

      {/* 3 Deception Profiles Explanation Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        {profileLevels.map((p) => (
          <div
            key={p.name}
            className={`p-5 rounded-xl bg-[#0c1424] border flex flex-col justify-between ${p.color}`}
          >
            <div>
              <div className="flex items-center justify-between mb-2">
                <h3 className="font-mono font-bold text-sm">{p.name} Profile</h3>
                <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-slate-900 border border-slate-800">
                  Tier {p.name === 'Basic' ? 'I' : p.name === 'Intermediate' ? 'II' : 'III'}
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                {p.description}
              </p>

              <div className="mt-4 pt-3 border-t border-slate-800/80 space-y-1.5 text-xs font-mono">
                <div className="flex justify-between text-slate-400">
                  <span>Tarpit Latency:</span>
                  <span className="text-slate-200">{p.tarpit}</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Deceptive Canaries:</span>
                  <span className="text-slate-200">{p.canaries}</span>
                </div>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Active Service Profiles & Manual Override */}
      <div className="p-5 rounded-xl bg-[#0c1424] border border-slate-800 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Sliders className="w-4 h-4 text-cyan-400" />
            <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
              Active Honeypot Service Profiles & Controls
            </h2>
          </div>
          <span className="text-[10px] font-mono text-slate-500">Live Database Synced</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3.5">
          {profiles.map((prof) => (
            <div
              key={prof.service_name}
              className="p-3.5 rounded-lg bg-slate-900/80 border border-slate-800 flex flex-col justify-between space-y-3"
            >
              <div>
                <span className="text-xs font-mono font-bold text-slate-200 block truncate">
                  {prof.service_name}
                </span>
                <div className="flex items-center justify-between mt-1 text-[11px] font-mono">
                  <span className="text-slate-500">Level:</span>
                  <span className={`font-semibold ${
                    prof.profile_level === 'Advanced' ? 'text-cyan-400' :
                    prof.profile_level === 'Intermediate' ? 'text-amber-400' : 'text-slate-300'
                  }`}>
                    {prof.profile_level}
                  </span>
                </div>
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-500">
                  <span>Delay:</span>
                  <span className="text-slate-300">{prof.delay_ms}ms</span>
                </div>
              </div>

              {/* Quick Level Switch Buttons */}
              <div className="flex items-center space-x-1 pt-2 border-t border-slate-800 text-[10px] font-mono">
                {['Basic', 'Intermediate', 'Advanced'].map((lvl) => (
                  <button
                    key={lvl}
                    onClick={() => handleApplyOverride(prof.service_name, lvl)}
                    disabled={isUpdating}
                    className={`flex-1 py-1 rounded transition-colors ${
                      prof.profile_level === lvl
                        ? 'bg-cyan-950 text-cyan-300 border border-cyan-800 font-bold'
                        : 'bg-slate-950 text-slate-500 hover:text-slate-300'
                    }`}
                  >
                    {lvl[0]}
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Autonomous Adaptation Rules Flow */}
      <div className="p-5 rounded-xl bg-[#0c1424] border border-slate-800 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Sparkles className="w-4 h-4 text-purple-400" />
            <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
              Autonomous Adaptive Rules Engine
            </h2>
          </div>
          <span className="text-[10px] font-mono text-purple-400 bg-purple-950 px-2 py-0.5 rounded border border-purple-800">
            4 Rules Active
          </span>
        </div>

        <div className="space-y-3">
          {adaptiveRules.map((rule, idx) => (
            <div
              key={idx}
              className="p-3.5 rounded-lg bg-slate-900/60 border border-slate-800/80 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs"
            >
              <div className="space-y-1 flex-1">
                <div className="flex items-center space-x-2">
                  <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
                    Target: {rule.target}
                  </span>
                  <span className="font-mono font-semibold text-amber-300">{rule.trigger}</span>
                </div>
                <p className="text-slate-300 text-xs pl-0.5">
                  <span className="text-cyan-400 font-mono font-medium">Deception Response: </span>
                  {rule.action}
                </p>
              </div>

              <div className="flex items-center space-x-2 font-mono text-[11px] text-emerald-400">
                <CheckCircle2 className="w-4 h-4" />
                <span>Enforced</span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
