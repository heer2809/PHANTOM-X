import React, { useState } from 'react';
import {
  Users,
  ShieldAlert,
  Terminal,
  Clock,
  Eye,
  Server,
  Activity,
  Search,
  ExternalLink,
  ChevronRight,
  Flame,
  Hash
} from 'lucide-react';

export default function AttackerProfilesTab({
  attackers = [],
  onSelectAttacker,
  onSelectEvent
}) {
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedProfile, setSelectedProfile] = useState(null);

  const filteredAttackers = attackers.filter((a) =>
    a.ip_address.toLowerCase().includes(searchTerm.toLowerCase()) ||
    (a.most_frequent_category && a.most_frequent_category.toLowerCase().includes(searchTerm.toLowerCase()))
  );

  const threatBadgeClass = (score) => {
    if (score >= 75) return 'text-rose-400 bg-rose-950/60 border-rose-800';
    if (score >= 50) return 'text-orange-400 bg-orange-950/60 border-orange-800';
    if (score >= 25) return 'text-amber-400 bg-amber-950/60 border-amber-800';
    return 'text-emerald-400 bg-emerald-950/60 border-emerald-800';
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl font-mono font-bold text-slate-100 flex items-center space-x-2">
            <Users className="w-5 h-5 text-cyan-400" />
            <span>ATTACKER BEHAVIOR PROFILING & THREAT CLUSTERING</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Aggregated behavioral intelligence per simulated attacker IP, grouping multi-stage sessions and targeted services.
          </p>
        </div>

        {/* Search */}
        <div className="mt-3 md:mt-0 relative w-64">
          <input
            type="text"
            placeholder="Search by IP or category..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
          />
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
        </div>
      </div>

      {/* Profiles Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
        {filteredAttackers.length > 0 ? (
          filteredAttackers.map((profile) => (
            <div
              key={profile.ip_address}
              className="rounded-xl bg-[#0c1424] border border-slate-800 hover:border-cyan-500/40 transition-all p-5 flex flex-col justify-between shadow-md group"
            >
              <div>
                {/* IP & Threat Score */}
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center space-x-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-cyan-400" />
                    <span className="font-mono font-bold text-sm text-cyan-300">
                      {profile.ip_address}
                    </span>
                  </div>

                  <span className={`text-[10px] font-mono px-2 py-0.5 rounded border uppercase font-bold ${threatBadgeClass(profile.threat_score)}`}>
                    THREAT: {Math.round(profile.threat_score)}/100
                  </span>
                </div>

                {/* Primary Category & Activity */}
                <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-800/80 space-y-2 text-xs font-mono">
                  <div className="flex justify-between text-slate-400">
                    <span className="text-slate-500">Primary Attack:</span>
                    <span className="text-slate-200 font-semibold">{profile.most_frequent_category || 'Multi-Vector'}</span>
                  </div>
                  <div className="flex justify-between text-slate-400">
                    <span className="text-slate-500">Sessions Traced:</span>
                    <span className="text-cyan-400">{profile.total_sessions || 1} active sessions</span>
                  </div>
                  <div className="flex justify-between text-slate-400">
                    <span className="text-slate-500">Total Interactions:</span>
                    <span className="text-slate-200">{profile.total_interactions || 0} events</span>
                  </div>
                </div>

                {/* Targeted Services */}
                <div className="mt-3">
                  <span className="text-[10px] font-mono uppercase text-slate-500 block mb-1">
                    Targeted Honeypot Decoys:
                  </span>
                  <div className="flex flex-wrap gap-1.5">
                    {profile.targeted_services && profile.targeted_services.length > 0 ? (
                      profile.targeted_services.map((svc, i) => (
                        <span key={i} className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-800">
                          {svc}
                        </span>
                      ))
                    ) : (
                      <span className="text-[10px] text-slate-500 font-mono">None</span>
                    )}
                  </div>
                </div>

                {/* Attempted Usernames */}
                {profile.attempted_usernames && profile.attempted_usernames.length > 0 && (
                  <div className="mt-3">
                    <span className="text-[10px] font-mono uppercase text-slate-500 block mb-1">
                      Attempted Accounts:
                    </span>
                    <div className="flex flex-wrap gap-1">
                      {profile.attempted_usernames.slice(0, 5).map((user, i) => (
                        <span key={i} className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-amber-950/50 text-amber-300 border border-amber-800/60">
                          {user}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Card Footer */}
              <div className="pt-3 mt-4 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono text-slate-500">
                <span>
                  First seen: {new Date(profile.first_seen).toLocaleDateString()}
                </span>
                <button
                  onClick={() => setSelectedProfile(profile)}
                  className="text-cyan-400 hover:text-cyan-300 flex items-center space-x-1 group-hover:underline"
                >
                  <span>Forensic Log</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          ))
        ) : (
          <div className="col-span-full py-16 text-center text-slate-500 font-mono text-xs">
            No attacker profiles recorded yet. Launch an attack in the Simulation Lab to generate adversary profiles.
          </div>
        )}
      </div>

      {/* Forensic Modal for Attacker IP */}
      {selectedProfile && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm animate-fadeIn">
          <div className="w-full max-w-xl bg-[#0c1322] border border-cyan-500/40 rounded-xl p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="font-mono font-bold text-slate-100 text-sm flex items-center space-x-2">
                  <span>Attacker Forensic Profile: {selectedProfile.ip_address}</span>
                </h3>
                <span className="text-xs text-slate-400">Behavioral timeline and targeted decoy inventory</span>
              </div>
              <button
                onClick={() => setSelectedProfile(null)}
                className="text-slate-400 hover:text-slate-200 text-xs font-mono"
              >
                Close
              </button>
            </div>

            <div className="space-y-3 text-xs text-slate-300 font-mono">
              <div className="grid grid-cols-2 gap-2 bg-slate-950 p-3 rounded-lg border border-slate-800">
                <div>
                  <span className="text-[10px] text-slate-500 block">Threat Score</span>
                  <span className="text-cyan-300 font-bold text-sm">{Math.round(selectedProfile.threat_score)} / 100</span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-500 block">Total Interactions</span>
                  <span className="text-slate-200 font-bold text-sm">{selectedProfile.total_interactions}</span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-500 block">First Seen</span>
                  <span className="text-slate-400 text-[11px]">{new Date(selectedProfile.first_seen).toLocaleString()}</span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-500 block">Last Activity</span>
                  <span className="text-slate-400 text-[11px]">{new Date(selectedProfile.last_seen).toLocaleString()}</span>
                </div>
              </div>

              {selectedProfile.suspicious_commands && selectedProfile.suspicious_commands.length > 0 && (
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                  <span className="text-[10px] text-slate-500 uppercase block font-semibold">Captured Commands:</span>
                  <div className="space-y-1 max-h-32 overflow-y-auto">
                    {selectedProfile.suspicious_commands.map((cmd, i) => (
                      <div key={i} className="text-emerald-300 text-[11px] bg-slate-900 p-1 rounded font-mono">
                        {cmd}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="flex justify-end pt-2">
              <button
                onClick={() => setSelectedProfile(null)}
                className="px-4 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded-lg"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
