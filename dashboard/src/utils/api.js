// API base URL
const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:8081';

// API endpoints with versioning
export const API_ENDPOINTS = {
  // Authentication
  LOGIN: '/api/v1/login',
  HEALTH: '/api/v1/health',
  
  // Authenticated routes
  AUTH_REFRESH: '/api/v1/auth/refresh',
  AUTH_PROFILE: '/api/v1/auth/profile',
  
  // Logs
  LOGS: '/api/v1/logs',
  RECEIVE_LOGS: '/api/v1/logs',
  
  // Devices
  DEVICES: '/api/v1/devices',
  REGISTER_DEVICE: '/api/v1/devices',
  
  // Alerts
  ALERTS: '/api/v1/alerts',
  ALERT_HISTORY: '/api/v1/alerts/history',
  CREATE_ALERT: '/api/v1/alerts/create',
  UPDATE_ALERT_STATUS: '/api/v1/alerts/:id/status',
  ALERTS_WS: '/api/v1/alerts/ws',
  
  // Rules
  RULES: '/api/v1/rules',
  CREATE_RULE: '/api/v1/rules',
  
  // Users
  USERS: '/api/v1/users',
  
  // Audit
  AUDIT_LOGS: '/api/v1/audit',
  
  // Network
  NETWORK_CONNECTIONS: '/api/v1/network/connections',
  NETWORK_DNS_QUERIES: '/api/v1/network/dns-queries',
  NETWORK_THREATS: '/api/v1/network/threats',
  
  // Files
  FILE_CHANGES: '/api/v1/files/changes',
  FILE_BASELINES: '/api/v1/files/baselines',
  
  // Behavior
  BEHAVIOR_PROFILES: '/api/v1/behavior/profiles',
  BEHAVIOR_EVENTS: '/api/v1/behavior/events',
  BEHAVIOR_ALERTS: '/api/v1/behavior/alerts',
  
  // MITRE
  MITRE_TECHNIQUES: '/api/v1/mitre/techniques',
  MITRE_ALERTS: '/api/v1/mitre/alerts',
  MITRE_ATTACK_CHAIN: '/api/v1/mitre/attack-chain',
  
  // YARA
  YARA_RULES: '/api/v1/yara/rules',
  YARA_CREATE_RULE: '/api/v1/yara/rules',
  YARA_UPDATE_RULE: '/api/v1/yara/rules/:id',
  YARA_DELETE_RULE: '/api/v1/yara/rules/:id',
  YARA_MATCHES: '/api/v1/yara/matches',
  
  // SIEM
  SIEM_STATUS: '/api/v1/siem/status',
  SIEM_TEST: '/api/v1/siem/test',
  SIEM_CONFIG: '/api/v1/siem/config',
  
  // HA
  HA_STATUS: '/api/v1/ha/status',
  HA_REPLICA_STATUS: '/api/v1/ha/replica-status',
  HA_STEP_DOWN: '/api/v1/ha/step-down',
  
  // ML
  ML_STATUS: '/api/v1/ml/status',
  ML_PREDICTIONS: '/api/v1/ml/predictions',
  ML_TRAIN: '/api/v1/ml/train',
  
  // Threat Intelligence
  THREAT_INTEL_STATUS: '/api/v1/threat-intel/status',
  THREAT_INTEL_STATS: '/api/v1/threat-intel/statistics',
  THREAT_INTEL_CHECK_IOC: '/api/v1/threat-intel/check-ioc',
  THREAT_INTEL_TOP_MALICIOUS: '/api/v1/threat-intel/top-malicious',
  THREAT_INTEL_SEARCH: '/api/v1/threat-intel/search',
  THREAT_INTEL_EXPORT: '/api/v1/threat-intel/export',
  THREAT_INTEL_START: '/api/v1/threat-intel/start',
  THREAT_INTEL_STOP: '/api/v1/threat-intel/stop',
  THREAT_INTEL_THREATS: '/api/v1/threat-intel/top-malicious',
  THREAT_INTEL_CREATE_THREAT: '/api/v1/threat-intel/start',
  
  // Mobile
  MOBILE_DEVICES: '/api/v1/mobile/devices',
  MOBILE_EVENTS: '/api/v1/mobile/devices/:id/events',
  MOBILE_APPS: '/api/v1/mobile/devices/:id/apps',
  MOBILE_NETWORK: '/api/v1/mobile/devices/:id/network',
  
  // Forensics
  FORENSICS_INVESTIGATIONS: '/api/v1/forensics/investigations',
  FORENSICS_CREATE_CASE: '/api/v1/forensics/investigations',
  FORENSICS_CASE: '/api/v1/forensics/investigations/:id',
  FORENSICS_UPDATE_CASE: '/api/v1/forensics/investigations/:id',
  FORENSICS_CLOSE_CASE: '/api/v1/forensics/investigations/:id/close',
  FORENSICS_TIMELINE: '/api/v1/forensics/investigations/:id/timeline',
  FORENSICS_REPORT: '/api/v1/forensics/investigations/:id/report',
  FORENSICS_EVIDENCE: '/api/v1/forensics/evidence',
  FORENSICS_ADD_EVIDENCE: '/api/v1/forensics/evidence',
  FORENSICS_ANALYZE_EVIDENCE: '/api/v1/forensics/evidence/:id/analyze',
  FORENSICS_ACTIVE_CASES: '/api/v1/forensics/active-cases',
  FORENSICS_STATISTICS: '/api/v1/forensics/statistics',
  
  // Multi-tenant
  TENANT: '/api/v1/tenant',
  TENANT_METRICS: '/api/v1/tenant/:id/metrics',
  TENANT_INVOICE: '/api/v1/tenant/:id/invoice',
  
  // Compliance
  COMPLIANCE_DASHBOARD: '/api/v1/compliance/dashboard',
  COMPLIANCE_REPORTS: '/api/v1/compliance/reports',
  COMPLIANCE_CREATE_REPORT: '/api/v1/compliance/reports',
  COMPLIANCE_REPORT: '/api/v1/compliance/reports/:id',
  COMPLIANCE_TEMPLATES: '/api/v1/compliance/templates',
  COMPLIANCE_SCHEDULES: '/api/v1/compliance/schedules',
  COMPLIANCE_CREATE_SCHEDULE: '/api/v1/compliance/schedules',
  COMPLIANCE_STANDARDS: '/api/v1/compliance/standards',
  
  // Playbooks
  PLAYBOOKS: '/api/v1/playbooks',
  PLAYBOOK: '/api/v1/playbooks/:id',
  EXECUTE_PLAYBOOK: '/api/v1/playbooks/:id/execute',
  PLAYBOOK_STATISTICS: '/api/v1/playbooks/statistics',
  PLAYBOOK_ENGINE_START: '/api/v1/playbooks/start',
  PLAYBOOK_ENGINE_STOP: '/api/v1/playbooks/stop'
};

// Helper function to build full API URL
export const buildApiUrl = (endpoint, params = {}) => {
  let url = `${API_BASE_URL}${endpoint}`;
  
  // Replace URL parameters
  Object.keys(params).forEach(key => {
    url = url.replace(`:${key}`, params[key]);
  });
  
  return url;
};

// Generic fetch wrapper with error handling
export const apiCall = async (endpoint, options = {}) => {
  try {
    const url = buildApiUrl(endpoint, options.params || {});
    
    // Get JWT token from localStorage
    const token = localStorage.getItem('token');
    
    const response = await fetch(url, {
      headers: {
        'Content-Type': 'application/json',
        ...(token && { 'Authorization': `Bearer ${token}` }),
        ...(options.headers || {})
      },
      ...(options.method ? { method: options.method } : {}),
      ...(options.body ? { body: JSON.stringify(options.body) } : {})
    });
    
    if (!response.ok) {
      throw new Error(`API call failed: ${response.status} ${response.statusText}`);
    }
    
    return await response.json();
  } catch (error) {
    console.error('API call error:', error);
    throw error;
  }
};
