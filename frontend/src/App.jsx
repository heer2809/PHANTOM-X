import React, { useState, useEffect, useCallback } from 'react';
import Navbar from './components/Navbar';
import Sidebar from './components/Sidebar';
import EventDetailModal from './components/EventDetailModal';

// Module Tabs
import OverviewTab from './components/OverviewTab';
import HoneypotsTab from './components/HoneypotsTab';
import SimulationLabTab from './components/SimulationLabTab';
import LiveMonitoringTab from './components/LiveMonitoringTab';
import AiDetectionTab from './components/AiDetectionTab';
import AdaptiveEngineTab from './components/AdaptiveEngineTab';
import AttackerProfilesTab from './components/AttackerProfilesTab';
import ThreatIntelTab from './components/ThreatIntelTab';
import ReportsTab from './components/ReportsTab';
import SettingsTab from './components/SettingsTab';

// API & WebSocket Hook
import { api } from './services/api';
import { useWebSocket } from './hooks/useWebSocket';

export default function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [stats, setStats] = useState(null);
  const [honeypots, setHoneypots] = useState([]);
  const [events, setEvents] = useState([]);
  const [totalEvents, setTotalEvents] = useState(0);
  const [simulationHistory, setSimulationHistory] = useState([]);
  const [modelsInfo, setModelsInfo] = useState(null);
  const [adaptiveProfiles, setAdaptiveProfiles] = useState([]);
  const [adaptivePresets, setAdaptivePresets] = useState({});
  const [attackers, setAttackers] = useState([]);
  const [threatIntel, setThreatIntel] = useState(null);
  const [reports, setReports] = useState([]);

  // Modals & UI States
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [isOperatingHoneypot, setIsOperatingHoneypot] = useState(false);
  const [isSimulating, setIsSimulating] = useState(false);
  const [isRetraining, setIsRetraining] = useState(false);
  const [isGeneratingReport, setIsGeneratingReport] = useState(false);
  const [isUpdatingProfile, setIsUpdatingProfile] = useState(false);
  const [isLiveMonitoring, setIsLiveMonitoring] = useState(true);
  const [unreadAlerts, setUnreadAlerts] = useState(0);
  const [notificationToast, setNotificationToast] = useState(null);

  // Filters for Live Monitoring
  const [monitoringFilters, setMonitoringFilters] = useState({
    category: 'All',
    severity: 'All',
    honeypot: 'All',
    source_ip: '',
    limit: 50,
  });

  // Fetch initial telemetry data
  const fetchAllData = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const [
        statsData,
        honeypotsData,
        eventsData,
        historyData,
        modelsData,
        profilesData,
        attackersData,
        threatData,
        reportsData
      ] = await Promise.allSettled([
        api.getDashboardStats(),
        api.getHoneypots(),
        api.getEvents(monitoringFilters),
        api.getSimulationHistory(),
        api.getAiModelsInfo(),
        api.getAdaptiveProfiles(),
        api.getAttackers(),
        api.getThreatIntelSummary(),
        api.listReports()
      ]);

      if (statsData.status === 'fulfilled') setStats(statsData.value);
      if (honeypotsData.status === 'fulfilled') setHoneypots(honeypotsData.value);
      if (eventsData.status === 'fulfilled') {
        setEvents(eventsData.value.events || []);
        setTotalEvents(eventsData.value.total || 0);
      }
      if (historyData.status === 'fulfilled') setSimulationHistory(historyData.value || []);
      if (modelsData.status === 'fulfilled') setModelsInfo(modelsData.value);
      if (profilesData.status === 'fulfilled') setAdaptiveProfiles(profilesData.value || []);
      if (attackersData.status === 'fulfilled') setAttackers(attackersData.value || []);
      if (threatData.status === 'fulfilled') setThreatIntel(threatData.value);
      if (reportsData.status === 'fulfilled') setReports(reportsData.value || []);
    } catch (err) {
      console.error("Data refresh error:", err);
    } finally {
      setIsRefreshing(false);
    }
  }, [monitoringFilters]);

  useEffect(() => {
    fetchAllData();
  }, [fetchAllData]);

  // Handle live WebSocket incoming events
  const handleWsMessage = useCallback((msg) => {
    if (msg.type === 'attack_event') {
      const newEvent = msg.data;
      if (isLiveMonitoring) {
        setEvents((prev) => [newEvent, ...prev.slice(0, 99)]);
        setTotalEvents((prev) => prev + 1);
      }

      // Check for High or Critical severity for toast
      if (newEvent.severity === 'Critical' || newEvent.severity === 'High') {
        setUnreadAlerts((prev) => prev + 1);
        setNotificationToast({
          id: newEvent.id,
          title: `INTRUSION ALERT: ${newEvent.category}`,
          message: `${newEvent.source_ip} -> ${newEvent.service_name} (Threat Score: ${Math.round(newEvent.threat_score)}/100)`,
          severity: newEvent.severity,
          event: newEvent
        });
        setTimeout(() => setNotificationToast(null), 6000);
      }

      // Refresh lightweight stats
      api.getDashboardStats().then(setStats).catch(() => {});
    } else if (msg.type === 'adaptive_trigger') {
      // Refresh profiles
      api.getAdaptiveProfiles().then(setAdaptiveProfiles).catch(() => {});
      api.getHoneypots().then(setHoneypots).catch(() => {});
    }
  }, [isLiveMonitoring]);

  const { isConnected: isWsConnected } = useWebSocket(handleWsMessage);

  // Honeypot controls
  const handleStartHoneypot = async (name) => {
    setIsOperatingHoneypot(true);
    try {
      await api.startHoneypot(name);
      const updated = await api.getHoneypots();
      setHoneypots(updated);
    } catch (err) {
      alert(`Start failed: ${err.message}`);
    } finally {
      setIsOperatingHoneypot(false);
    }
  };

  const handleStopHoneypot = async (name) => {
    setIsOperatingHoneypot(true);
    try {
      await api.stopHoneypot(name);
      const updated = await api.getHoneypots();
      setHoneypots(updated);
    } catch (err) {
      alert(`Stop failed: ${err.message}`);
    } finally {
      setIsOperatingHoneypot(false);
    }
  };

  const handleRestartHoneypot = async (name) => {
    setIsOperatingHoneypot(true);
    try {
      await api.restartHoneypot(name);
      const updated = await api.getHoneypots();
      setHoneypots(updated);
    } catch (err) {
      alert(`Restart failed: ${err.message}`);
    } finally {
      setIsOperatingHoneypot(false);
    }
  };

  const handleStartAll = async () => {
    setIsOperatingHoneypot(true);
    try {
      await api.startAllHoneypots();
      const updated = await api.getHoneypots();
      setHoneypots(updated);
    } catch (err) {
      alert(`Start all failed: ${err.message}`);
    } finally {
      setIsOperatingHoneypot(false);
    }
  };

  const handleStopAll = async () => {
    setIsOperatingHoneypot(true);
    try {
      await api.stopAllHoneypots();
      const updated = await api.getHoneypots();
      setHoneypots(updated);
    } catch (err) {
      alert(`Stop all failed: ${err.message}`);
    } finally {
      setIsOperatingHoneypot(false);
    }
  };

  // Simulation Lab execution
  const handleRunSimulation = async (scenario, intensity, sourceIp) => {
    setIsSimulating(true);
    try {
      const res = await api.runSimulation(scenario, intensity, sourceIp);
      // Refresh stats & events
      fetchAllData();
      return res;
    } finally {
      setIsSimulating(false);
    }
  };

  // Retrain AI Models
  const handleRetrainModels = async () => {
    setIsRetraining(true);
    try {
      const res = await api.retrainAiModels();
      const info = await api.getAiModelsInfo();
      setModelsInfo(info);
      alert(res.message || "Models retrained successfully!");
    } catch (err) {
      alert(`Retraining failed: ${err.message}`);
    } finally {
      setIsRetraining(false);
    }
  };

  // Generate Report
  const handleGenerateReport = async () => {
    setIsGeneratingReport(true);
    try {
      const res = await api.generatePdfReport();
      const updatedReports = await api.listReports();
      setReports(updatedReports);
      setActiveTab('reports');
    } catch (err) {
      alert(`Report compilation failed: ${err.message}`);
    } finally {
      setIsGeneratingReport(false);
    }
  };

  // Update Deception Profile
  const handleUpdateProfile = async (serviceName, profileLevel, delayMs, fakeTokens) => {
    setIsUpdatingProfile(true);
    try {
      await api.updateAdaptiveProfile(serviceName, profileLevel, delayMs, fakeTokens);
      const [updatedProfiles, updatedHoneypots] = await Promise.all([
        api.getAdaptiveProfiles(),
        api.getHoneypots()
      ]);
      setAdaptiveProfiles(updatedProfiles);
      setHoneypots(updatedHoneypots);
    } finally {
      setIsUpdatingProfile(false);
    }
  };

  // Clear Events
  const handleClearEvents = async () => {
    await api.clearEvents();
    setEvents([]);
    setTotalEvents(0);
    fetchAllData();
  };

  const activeHoneypotsCount = honeypots.filter((h) => h.status === 'running').length;

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex flex-col">
      {/* Top Navigation */}
      <Navbar
        activeHoneypotsCount={activeHoneypotsCount}
        totalHoneypotsCount={honeypots.length || 5}
        isWsConnected={isWsConnected}
        onQuickSimulate={() => setActiveTab('simulation')}
        onGenerateReport={handleGenerateReport}
        unreadAlertsCount={unreadAlerts}
        onRefreshData={fetchAllData}
        isRefreshing={isRefreshing}
      />

      {/* Main Body with Sidebar + Tab Content */}
      <div className="flex-1 flex overflow-hidden">
        {/* Navigation Sidebar */}
        <Sidebar
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          counts={{
            activeHoneypots: activeHoneypotsCount,
            liveEvents: events.length,
            attackersCount: attackers.length
          }}
        />

        {/* Content Pane */}
        <main className="flex-1 overflow-y-auto p-6 lg:p-8">
          {activeTab === 'overview' && (
            <OverviewTab
              stats={stats}
              recentEvents={events}
              onSelectEvent={setSelectedEvent}
              onSwitchTab={setActiveTab}
            />
          )}

          {activeTab === 'honeypots' && (
            <HoneypotsTab
              honeypots={honeypots}
              onStartHoneypot={handleStartHoneypot}
              onStopHoneypot={handleStopHoneypot}
              onRestartHoneypot={handleRestartHoneypot}
              onStartAll={handleStartAll}
              onStopAll={handleStopAll}
              isOperating={isOperatingHoneypot}
            />
          )}

          {activeTab === 'simulation' && (
            <SimulationLabTab
              onRunSimulation={handleRunSimulation}
              simulationHistory={simulationHistory}
              isSimulating={isSimulating}
            />
          )}

          {activeTab === 'monitoring' && (
            <LiveMonitoringTab
              events={events}
              totalEvents={totalEvents}
              onSelectEvent={setSelectedEvent}
              onFilterChange={setMonitoringFilters}
              filters={monitoringFilters}
              onClearEvents={handleClearEvents}
              isLive={isLiveMonitoring}
              onToggleLive={() => setIsLiveMonitoring(!isLiveMonitoring)}
            />
          )}

          {activeTab === 'ai' && (
            <AiDetectionTab
              modelsInfo={modelsInfo}
              onAnalyzeCommand={api.analyzeCommand}
              onRetrainModels={handleRetrainModels}
              isRetraining={isRetraining}
            />
          )}

          {activeTab === 'adaptive' && (
            <AdaptiveEngineTab
              profiles={adaptiveProfiles}
              presets={adaptivePresets}
              onUpdateProfile={handleUpdateProfile}
              isUpdating={isUpdatingProfile}
            />
          )}

          {activeTab === 'attackers' && (
            <AttackerProfilesTab
              attackers={attackers}
              onSelectAttacker={(ip) => api.getAttackerDetail(ip)}
              onSelectEvent={setSelectedEvent}
            />
          )}

          {activeTab === 'threat_intel' && (
            <ThreatIntelTab threatIntel={threatIntel} />
          )}

          {activeTab === 'reports' && (
            <ReportsTab
              reports={reports}
              onGenerateReport={handleGenerateReport}
              isGenerating={isGeneratingReport}
              stats={stats}
            />
          )}

          {activeTab === 'settings' && (
            <SettingsTab
              honeypots={honeypots}
              onClearEvents={handleClearEvents}
            />
          )}
        </main>
      </div>

      {/* High Threat Intrusion Toast Notification */}
      {notificationToast && (
        <div className="fixed bottom-6 right-6 z-50 max-w-md bg-[#0c1322] border border-rose-500/50 rounded-xl p-4 shadow-2xl shadow-rose-950/50 flex items-start space-x-3 animate-slideIn">
          <div className="p-2 rounded-lg bg-rose-950/80 text-rose-400 border border-rose-800">
            <span className="w-2 h-2 rounded-full bg-rose-400 animate-ping inline-block" />
          </div>
          <div className="flex-1">
            <h4 className="text-xs font-mono font-bold text-rose-300">{notificationToast.title}</h4>
            <p className="text-[11px] font-mono text-slate-300 mt-0.5">{notificationToast.message}</p>
            <button
              onClick={() => {
                setSelectedEvent(notificationToast.event);
                setNotificationToast(null);
              }}
              className="text-[11px] text-cyan-400 hover:underline font-mono mt-1 inline-block"
            >
              Inspect forensic telemetry &rarr;
            </button>
          </div>
          <button
            onClick={() => setNotificationToast(null)}
            className="text-slate-500 hover:text-slate-300 text-xs font-mono"
          >
            ✕
          </button>
        </div>
      )}

      {/* Global Event Detail Modal */}
      {selectedEvent && (
        <EventDetailModal
          event={selectedEvent}
          onClose={() => setSelectedEvent(null)}
        />
      )}
    </div>
  );
}
