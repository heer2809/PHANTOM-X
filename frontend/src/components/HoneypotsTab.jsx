import React, { useState } from 'react';
import {
  Server,
  Play,
  Square,
  RotateCcw,
  Shield,
  Activity,
  Terminal,
  Cpu,
  Database,
  Wifi,
  Globe,
  Radio,
  Clock,
  CheckCircle2,
  AlertCircle
} from 'lucide-react';

export default function HoneypotsTab({
  honeypots = [],
  onStartHoneypot,
  onStopHoneypot,
  onRestartHoneypot,
  onStartAll,
  onStopAll,
  isOperating = false
}) {
  const [selectedService, setSelectedService] = useState(null);

  // Icon mapping by service type
  const getServiceIcon = (type) => {
    switch (type) {
      case 'ssh':
        return <Terminal className="w-5 h-5 text-cyan-400" />;
      case 'telnet':
        return <Radio className="w-5 h-5 text-purple-400" />;
      case 'http':
        return <Globe className="w-5 h-5 text-blue-400" />;
      case 'iot_mqtt':
        return <Wifi className="w-5 h-5 text-emerald-400" />;
      case 'db':
        return <Database className="w-5 h-5 text-amber-400" />;
      default:
        return <Server className="w-5 h-5 text-slate-400" />;
    }
  };

  // IoT simulated devices list for IoT Honeypot
  const iotDevices = [
    { name: 'HikVision IP Camera', model: 'DS-2CD2042WD-I', protocol: 'MQTT/RTSP', state: 'Streaming / Telemetry Emulated' },
    { name: 'MikroTik Edge Router', model: 'RB750Gr3', protocol: 'MQTT/RouterOS', state: 'Vulnerable Gateway Emulation' },
    { name: 'Siemens Industrial Sensor', model: 'S7-1200 PLC', protocol: 'MQTT/Modbus', state: 'Active SCADA Simulation' },
    { name: 'Zigbee Home Gateway', model: 'ZGW-04', protocol: 'MQTT/Zigbee', state: 'Listening on topics /iot/home/#' },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl font-mono font-bold text-slate-100 flex items-center space-x-2">
            <Server className="w-5 h-5 text-cyan-400" />
            <span>HONEYPOT DECEPTION MANAGEMENT</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Real-time management and state control of active cyber deception listeners across network protocols.
          </p>
        </div>

        <div className="mt-3 md:mt-0 flex items-center space-x-2 text-xs">
          <button
            onClick={onStartAll}
            disabled={isOperating}
            className="px-3.5 py-1.5 rounded-lg bg-emerald-600/30 hover:bg-emerald-600/50 text-emerald-300 border border-emerald-500/40 font-medium flex items-center space-x-1.5 transition-all disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5 text-emerald-400" />
            <span>Start All Decoys</span>
          </button>
          <button
            onClick={onStopAll}
            disabled={isOperating}
            className="px-3.5 py-1.5 rounded-lg bg-rose-600/30 hover:bg-rose-600/50 text-rose-300 border border-rose-500/40 font-medium flex items-center space-x-1.5 transition-all disabled:opacity-50"
          >
            <Square className="w-3.5 h-3.5 text-rose-400" />
            <span>Stop All Decoys</span>
          </button>
        </div>
      </div>

      {/* Honeypots Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
        {honeypots.map((service) => {
          const isRunning = service.status === 'running';

          return (
            <div
              key={service.name}
              className={`rounded-xl bg-[#0c1424] border transition-all shadow-md flex flex-col justify-between overflow-hidden ${
                isRunning
                  ? 'border-slate-800 hover:border-cyan-500/50 shadow-glow-cyan'
                  : 'border-slate-800/60 opacity-80'
              }`}
            >
              {/* Card Header */}
              <div className="p-5 border-b border-slate-800/80">
                <div className="flex items-start justify-between">
                  <div className="flex items-center space-x-3">
                    <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                      {getServiceIcon(service.service_type)}
                    </div>
                    <div>
                      <h3 className="font-mono font-bold text-slate-100 text-sm">{service.name}</h3>
                      <div className="flex items-center space-x-2 mt-1">
                        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-900 text-cyan-300 border border-slate-800">
                          PORT: {service.port}
                        </span>
                        <span className="text-[10px] font-mono uppercase text-slate-400">
                          {service.service_type.toUpperCase()}
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* Status Indicator */}
                  <div className="flex items-center space-x-1.5">
                    <span
                      className={`w-2 h-2 rounded-full ${
                        isRunning ? 'bg-emerald-400 animate-pulse' : 'bg-rose-500'
                      }`}
                    />
                    <span
                      className={`text-[10px] font-mono font-semibold uppercase ${
                        isRunning ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {service.status}
                    </span>
                  </div>
                </div>

                <p className="text-xs text-slate-400 mt-3 line-clamp-2">
                  {service.description || 'Simulated vulnerable cyber deception endpoint.'}
                </p>
              </div>

              {/* Service Metrics */}
              <div className="p-5 bg-slate-950/40 space-y-3 text-xs">
                <div className="grid grid-cols-3 gap-2 text-center">
                  <div className="p-2 rounded bg-slate-900/60 border border-slate-800/80">
                    <span className="text-[10px] text-slate-500 font-mono block">Attacks</span>
                    <span className="text-sm font-mono font-bold text-cyan-300">
                      {service.interaction_count || 0}
                    </span>
                  </div>
                  <div className="p-2 rounded bg-slate-900/60 border border-slate-800/80">
                    <span className="text-[10px] text-slate-500 font-mono block">Threat Level</span>
                    <span className={`text-xs font-mono font-semibold ${
                      service.threat_level === 'Critical' ? 'text-rose-400' :
                      service.threat_level === 'High' ? 'text-orange-400' :
                      service.threat_level === 'Medium' ? 'text-amber-400' : 'text-emerald-400'
                    }`}>
                      {service.threat_level || 'Low'}
                    </span>
                  </div>
                  <div className="p-2 rounded bg-slate-900/60 border border-slate-800/80">
                    <span className="text-[10px] text-slate-500 font-mono block">Profile</span>
                    <span className="text-xs font-mono font-semibold text-purple-300">
                      {service.deception_profile || 'Basic'}
                    </span>
                  </div>
                </div>

                <div className="flex items-center justify-between text-[11px] text-slate-500 font-mono pt-1">
                  <span className="flex items-center space-x-1">
                    <Clock className="w-3 h-3 text-slate-400" />
                    <span>Last Interaction:</span>
                  </span>
                  <span className="text-slate-300">
                    {service.last_interaction
                      ? new Date(service.last_interaction).toLocaleTimeString()
                      : 'None recorded'}
                  </span>
                </div>
              </div>

              {/* Action Controls */}
              <div className="p-3 bg-slate-900/90 border-t border-slate-800/80 flex items-center justify-between">
                <button
                  onClick={() => setSelectedService(service)}
                  className="text-xs font-mono text-cyan-400 hover:text-cyan-300 underline underline-offset-4"
                >
                  View Blueprint
                </button>

                <div className="flex items-center space-x-1.5">
                  {isRunning ? (
                    <button
                      onClick={() => onStopHoneypot(service.name)}
                      disabled={isOperating}
                      className="p-1.5 text-rose-400 hover:bg-rose-950/60 rounded border border-transparent hover:border-rose-800 transition-colors"
                      title="Stop Honeypot"
                    >
                      <Square className="w-3.5 h-3.5" />
                    </button>
                  ) : (
                    <button
                      onClick={() => onStartHoneypot(service.name)}
                      disabled={isOperating}
                      className="p-1.5 text-emerald-400 hover:bg-emerald-950/60 rounded border border-transparent hover:border-emerald-800 transition-colors"
                      title="Start Honeypot"
                    >
                      <Play className="w-3.5 h-3.5" />
                    </button>
                  )}
                  <button
                    onClick={() => onRestartHoneypot(service.name)}
                    disabled={isOperating}
                    className="p-1.5 text-slate-400 hover:text-cyan-300 hover:bg-slate-800 rounded transition-colors"
                    title="Restart Honeypot"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* IoT Sub-Device Emulation Showcase (Special Section for IoT Honeypot) */}
      <div className="p-5 rounded-xl bg-[#0c1424] border border-slate-800 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Wifi className="w-4 h-4 text-emerald-400" />
            <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
              Active Simulated IoT Device Fleet (MQTT Port 1883)
            </h2>
          </div>
          <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950 px-2 py-0.5 rounded border border-emerald-800">
            4 Devices Virtualized
          </span>
        </div>

        <p className="text-xs text-slate-400 leading-relaxed">
          The PHANTOM-X IoT Honeypot emulates multiple vulnerable smart infrastructure endpoints using synthetic MQTT message brokers and protocol payloads. Unauthorized publish and subscribe interactions trigger automatic intrusion telemetry.
        </p>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5 pt-2">
          {iotDevices.map((dev, i) => (
            <div key={i} className="p-3.5 rounded-lg bg-slate-900/80 border border-slate-800/80 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-200">{dev.name}</span>
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
              </div>
              <p className="text-[10px] font-mono text-cyan-400">{dev.model} • {dev.protocol}</p>
              <div className="text-[10px] text-slate-400 font-mono bg-slate-950 p-1.5 rounded border border-slate-800/60">
                {dev.state}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Service Details Modal */}
      {selectedService && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm">
          <div className="w-full max-w-lg bg-[#0c1322] border border-cyan-500/40 rounded-xl p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-mono font-bold text-slate-100 text-sm flex items-center space-x-2">
                <span>{selectedService.name} - Blueprint & Port Spec</span>
              </h3>
              <button
                onClick={() => setSelectedService(null)}
                className="text-slate-400 hover:text-slate-200 text-xs font-mono"
              >
                Close
              </button>
            </div>

            <div className="space-y-3 text-xs text-slate-300">
              <div className="p-3 rounded bg-slate-950 font-mono space-y-1.5 text-[11px] border border-slate-800">
                <div><span className="text-slate-500">Service: </span><span className="text-cyan-300">{selectedService.name}</span></div>
                <div><span className="text-slate-500">Listening Port: </span><span className="text-cyan-300">{selectedService.port}</span></div>
                <div><span className="text-slate-500">Service Protocol: </span><span className="text-slate-200">{selectedService.service_type}</span></div>
                <div><span className="text-slate-500">Current Status: </span><span className={selectedService.status === 'running' ? 'text-emerald-400' : 'text-rose-400'}>{selectedService.status}</span></div>
                <div><span className="text-slate-500">Deception Profile: </span><span className="text-purple-300">{selectedService.deception_profile}</span></div>
              </div>

              <div className="p-3 rounded bg-slate-900/80 border border-slate-800 text-[11px] space-y-2">
                <span className="font-mono text-slate-400 uppercase font-semibold block">Safety Guarantees</span>
                <ul className="list-disc list-inside space-y-1 text-slate-400">
                  <li>Isolated in safe local socket thread with strict timeout.</li>
                  <li>No shell execution on host operating system.</li>
                  <li>All authentication attempts recorded as SHA-256 digests.</li>
                  <li>Synthetic filesystem and decoy banners only.</li>
                </ul>
              </div>
            </div>

            <div className="flex justify-end pt-2">
              <button
                onClick={() => setSelectedService(null)}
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
