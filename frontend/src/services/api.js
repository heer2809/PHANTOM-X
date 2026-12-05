// PHANTOM-X API Client Service

const API_BASE = '/api';

async function request(url, options = {}) {
  const defaultHeaders = {
    'Content-Type': 'application/json',
  };

  const response = await fetch(`${API_BASE}${url}`, {
    ...options,
    headers: {
      ...defaultHeaders,
      ...options.headers,
    },
  });

  if (!response.ok) {
    let errMsg = `Request failed: ${response.status} ${response.statusText}`;
    try {
      const errData = await response.json();
      if (errData && errData.detail) errMsg = errData.detail;
    } catch (_) {}
    throw new Error(errMsg);
  }

  // If response is a file/blob
  const contentType = response.headers.get('content-type');
  if (contentType && contentType.includes('application/pdf')) {
    return response.blob();
  }

  return response.json();
}

export const api = {
  // Health
  getHealth: () => fetch('/health').then(r => r.json()),

  // Dashboard
  getDashboardStats: () => request('/dashboard/stats'),
  getRecentEvents: (limit = 15) => request(`/dashboard/recent-events?limit=${limit}`),

  // Honeypots
  getHoneypots: () => request('/honeypots'),
  startHoneypot: (name) => request(`/honeypots/${encodeURIComponent(name)}/start`, { method: 'POST' }),
  stopHoneypot: (name) => request(`/honeypots/${encodeURIComponent(name)}/stop`, { method: 'POST' }),
  restartHoneypot: (name) => request(`/honeypots/${encodeURIComponent(name)}/restart`, { method: 'POST' }),
  startAllHoneypots: () => request('/honeypots/start-all', { method: 'POST' }),
  stopAllHoneypots: () => request('/honeypots/stop-all', { method: 'POST' }),

  // Simulation Lab
  runSimulation: (scenario, intensity = 'medium', sourceIp = null) =>
    request('/simulation/run', {
      method: 'POST',
      body: JSON.stringify({ scenario, intensity, source_ip: sourceIp }),
    }),
  getSimulationHistory: (limit = 20) => request(`/simulation/history?limit=${limit}`),

  // Events & Live Monitoring
  getEvents: (filters = {}) => {
    const params = new URLSearchParams();
    if (filters.category && filters.category !== 'All') params.append('category', filters.category);
    if (filters.severity && filters.severity !== 'All') params.append('severity', filters.severity);
    if (filters.honeypot && filters.honeypot !== 'All') params.append('honeypot', filters.honeypot);
    if (filters.source_ip) params.append('source_ip', filters.source_ip);
    if (filters.limit) params.append('limit', filters.limit);
    if (filters.offset) params.append('offset', filters.offset);
    return request(`/events?${params.toString()}`);
  },
  getEventDetail: (id) => request(`/events/${id}`),
  clearEvents: () => request('/events/clear', { method: 'DELETE' }),

  // AI & Detection
  getAiModelsInfo: () => request('/ai/models'),
  analyzeCommand: (command) =>
    request('/ai/analyze-command', {
      method: 'POST',
      body: JSON.stringify({ command }),
    }),
  retrainAiModels: () => request('/ai/retrain', { method: 'POST' }),

  // Adaptive Deception
  getAdaptiveProfiles: () => request('/adaptive/profiles'),
  getAdaptivePresets: () => request('/adaptive/presets'),
  updateAdaptiveProfile: (serviceName, profileLevel, delayMs, fakeTokens) =>
    request(`/adaptive/profiles/${encodeURIComponent(serviceName)}`, {
      method: 'PUT',
      body: JSON.stringify({
        profile_level: profileLevel,
        delay_ms: delayMs,
        fake_tokens_enabled: fakeTokens,
      }),
    }),

  // Attacker Profiles
  getAttackers: (limit = 50) => request(`/attackers?limit=${limit}`),
  getAttackerDetail: (ip) => request(`/attackers/${encodeURIComponent(ip)}`),

  // Threat Intel
  getThreatIntelSummary: () => request('/threat-intel/summary'),

  // Reports
  generatePdfReport: () => request('/reports/generate-pdf', { method: 'POST' }),
  listReports: () => request('/reports/list'),
  downloadReportUrl: (filename) => `/api/reports/download/${encodeURIComponent(filename)}`,
};
