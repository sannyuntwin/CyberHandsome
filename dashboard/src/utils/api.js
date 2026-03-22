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
  PLAYBOOK_ENGINE_STOP: '/api/v1/playbooks/stop',
  
  // Executive Dashboard
  EXECUTIVE_DASHBOARD: '/api/v1/executive/dashboard',
  EXECUTIVE_METRICS: '/api/v1/executive/metrics',
  EXECUTIVE_KPIS: '/api/v1/executive/kpis',
  EXECUTIVE_REPORTS: '/api/v1/executive/reports',
  
  // AI Insights
  AI_INSIGHTS: '/api/v1/ai/insights',
  AI_QUERY: '/api/v1/ai/query',
  AI_PREDICTIONS: '/api/v1/ai/predictions',
  AI_MODELS: '/api/v1/ai/models',
  
  // Threat Map
  THREAT_MAP: '/api/v1/threat-map',
  THREAT_REGIONS: '/api/v1/threat-map/regions',
  THREAT_ACTORS: '/api/v1/threat-map/actors',
  THREAT_LANDSCAPE: '/api/v1/threat-map/landscape',
  
  // Financial Metrics
  FINANCIAL_METRICS: '/api/v1/financial/metrics',
  FINANCIAL_ROI: '/api/v1/financial/roi',
  FINANCIAL_BUDGET: '/api/v1/financial/budget',
  FINANCIAL_VENDORS: '/api/v1/financial/vendors',
  
  // Zero Trust
  ZERO_TRUST_STATUS: '/api/v1/zero-trust/status',
  ZERO_TRUST_POLICIES: '/api/v1/zero-trust/policies',
  ZERO_TRUST_SESSIONS: '/api/v1/zero-trust/sessions',
  ZERO_TRUST_TRUST: '/api/v1/zero-trust/trust',
  
  // Cloud Security
  CLOUD_SECURITY_STATUS: '/api/v1/cloud-security/status',
  CLOUD_SECURITY_AWS: '/api/v1/cloud-security/aws',
  CLOUD_SECURITY_AZURE: '/api/v1/cloud-security/azure',
  CLOUD_SECURITY_GCP: '/api/v1/cloud-security/gcp',
  
  // Mobile Security
  MOBILE_SECURITY_METRICS: '/api/v1/mobile-security/metrics',
  MOBILE_SECURITY_BYOD: '/api/v1/mobile-security/byod',
  MOBILE_SECURITY_REMOTE: '/api/v1/mobile-security/remote',
  
  // Business Intelligence
  BI_ERP_INTEGRATION: '/api/v1/bi/erp',
  BI_ITSM_INTEGRATION: '/api/v1/bi/itsm',
  BI_CRM_INTEGRATION: '/api/v1/bi/crm',
  BI_IMPACT_ANALYSIS: '/api/v1/bi/impact',
  
  // Risk Management
  RISK_ASSESSMENT: '/api/v1/risk/assessment',
  RISK_SIMULATION: '/api/v1/risk/simulation',
  RISK_FACTORS: '/api/v1/risk/factors',
  RISK_MITIGATION: '/api/v1/risk/mitigation',
  
  // API Marketplace
  API_MARKETPLACE_APPS: '/api/v1/marketplace/apps',
  API_MARKETPLACE_DEVELOPERS: '/api/v1/marketplace/developers',
  API_MARKETPLACE_INTEGRATIONS: '/api/v1/marketplace/integrations',
  
  // Executive Briefing
  EXECUTIVE_BRIEFING: '/api/v1/executive-briefing',
  EXECUTIVE_SUMMARY: '/api/v1/executive-briefing/summary',
  EXECUTIVE_STORY: '/api/v1/executive-briefing/story',
  
  // Archive Analysis
  ARCHIVE_ANALYSIS: '/api/v1/archive/analysis',
  ARCHIVE_TRENDS: '/api/v1/archive/trends',
  ARCHIVE_HISTORY: '/api/v1/archive/history',
  ARCHIVE_EXPORT: '/api/v1/archive/export'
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

// Mock data for development
const getMockData = (endpoint) => {
  switch (endpoint) {
    case API_ENDPOINTS.HEALTH:
      return {
        status: 'healthy',
        timestamp: new Date(),
        version: '2.0.0',
        features: {
          authentication: true,
          rate_limiting: true,
          ddos_protection: false,
          tls_enabled: false,
          audit_logging: true,
          network_monitoring: true,
          file_monitoring: true,
          behavioral_analytics: true,
          mitre_attack: true,
          yara_scanner: true,
          siem_integration: true,
          monitoring: true,
          high_availability: true,
          ml_detection: true,
          threat_intel: true,
          response_engine: true,
          mobile_support: true,
          real_time_alerts: true,
          forensics: true,
          multi_tenant: true,
          compliance_reporting: true
        }
      };
    case API_ENDPOINTS.DEVICES:
      return [
        { device_id: 'device-001', hostname: 'endpoint-001', os: 'Windows 10', status: 'online' },
        { device_id: 'device-002', hostname: 'endpoint-002', os: 'Ubuntu 20.04', status: 'online' }
      ];
    case API_ENDPOINTS.ALERTS:
      return {
        alerts: [
          {
            id: 'alert-1',
            title: 'Suspicious Process Activity',
            description: 'Unusual process behavior detected',
            severity: 'high',
            type: 'process',
            status: 'active',
            timestamp: new Date().toISOString(),
            device_id: 'endpoint-001'
          }
        ]
      };
    case API_ENDPOINTS.ML_STATUS:
      return {
        status: 'active',
        models_trained: 15,
        accuracy: 0.92,
        last_training: new Date().toISOString(),
        predictions_today: 127
      };
    case API_ENDPOINTS.THREAT_INTEL_TOP_MALICIOUS:
      return {
        threats: [
          {
            id: 'threat-1',
            indicator: { value: 'Trojan.GenericKD', type: 'malware' },
            severity: 'high',
            confidence: 95,
            first_seen: new Date().toISOString(),
            source: 'Threat Feed Alpha'
          }
        ]
      };
    case API_ENDPOINTS.MOBILE_DEVICES:
      return [
        { device_id: 'mobile-001', device_type: 'Android', os_version: '11', status: 'online' }
      ];
    case API_ENDPOINTS.AUTH_PROFILE:
      return {
        id: 'dev-user',
        username: 'admin',
        email: 'admin@cyberhandsome.local',
        roles: ['admin'],
        is_active: true
      };
    case API_ENDPOINTS.COMPLIANCE_DASHBOARD:
      return {
        overall_compliance: 87.5,
        reports_generated: 12,
        active_schedules: 3,
        risk_level: 'low',
        compliance_by_standard: {
          gdpr: 92.5,
          hipaa: 88.0,
          sox: 95.2,
          pci_dss: 87.8,
          iso_27001: 90.1
        },
        recent_findings: [
          {
            id: 'finding-1',
            description: 'Missing encryption for data at rest',
            standard: 'gdpr',
            severity: 'medium'
          },
          {
            id: 'finding-2',
            description: 'Access control logs not retained for 90 days',
            standard: 'hipaa',
            severity: 'low'
          }
        ]
      };
    case API_ENDPOINTS.COMPLIANCE_REPORTS:
      return [
        {
          id: 'report-1',
          title: 'Q1 2024 GDPR Compliance Report',
          standard: 'gdpr',
          type: 'quarterly',
          status: 'completed',
          created_at: '2024-03-15T00:00:00Z',
          generated_at: '2024-03-20T00:00:00Z',
          compliance_score: 92.5,
          findings_count: 8
        },
        {
          id: 'report-2',
          title: 'Monthly HIPAA Assessment',
          standard: 'hipaa',
          type: 'monthly',
          status: 'generating',
          created_at: '2024-03-22T00:00:00Z',
          compliance_score: null,
          findings_count: null
        }
      ];
    case API_ENDPOINTS.COMPLIANCE_STANDARDS:
      return [
        { id: 'gdpr', name: 'GDPR', description: 'General Data Protection Regulation', category: 'Privacy' },
        { id: 'hipaa', name: 'HIPAA', description: 'Health Insurance Portability and Accountability Act', category: 'Healthcare' },
        { id: 'sox', name: 'SOX', description: 'Sarbanes-Oxley Act', category: 'Financial' },
        { id: 'pci_dss', name: 'PCI DSS', description: 'Payment Card Industry Data Security Standard', category: 'Payment' },
        { id: 'iso_27001', name: 'ISO 27001', description: 'Information Security Management', category: 'Security' }
      ];
    case API_ENDPOINTS.COMPLIANCE_SCHEDULES:
      return [
        {
          id: 'schedule-1',
          standard: 'GDPR',
          type: 'Quarterly',
          frequency: 'quarterly',
          next_run: '2024-04-01T00:00:00Z',
          enabled: true
        },
        {
          id: 'schedule-2',
          standard: 'HIPAA',
          type: 'Monthly',
          frequency: 'monthly',
          next_run: '2024-04-01T00:00:00Z',
          enabled: true
        }
      ];
    case API_ENDPOINTS.PLAYBOOK_STATISTICS:
      return { total_playbooks: 12, executed_today: 5, success_rate: 0.85 };
    default:
      return {};
  }
};

// Generic fetch wrapper with error handling and token refresh
export const apiCall = async (endpoint, options = {}) => {
  try {
    const url = buildApiUrl(endpoint, options.params || {});
    
    // Development mode bypass
    const devMode = true; // Set to false for production
    if (devMode) {
      // Return mock data for development
      return getMockData(endpoint);
    }
    
    // Get JWT token from localStorage
    let token = localStorage.getItem('token');
    
    const makeRequest = async (authToken) => {
      return fetch(url, {
        headers: {
          'Content-Type': 'application/json',
          ...(authToken && { 'Authorization': `Bearer ${authToken}` }),
          ...(options.headers || {})
        },
        ...(options.method ? { method: options.method } : {}),
        ...(options.body ? { body: JSON.stringify(options.body) } : {})
      });
    };

    let response = await makeRequest(token);

    // Handle 401 Unauthorized - try to refresh token
    if (response.status === 401 && token) {
      try {
        // Attempt to refresh the token
        const refreshResponse = await fetch(`${API_BASE_URL}/api/v1/auth/refresh`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${token}`
          }
        });

        if (refreshResponse.ok) {
          const refreshData = await refreshResponse.json();
          localStorage.setItem('token', refreshData.token);
          localStorage.setItem('tokenExpiresAt', refreshData.expires_at);
          
          // Retry the original request with new token
          response = await makeRequest(refreshData.token);
        } else {
          // Refresh failed, clear token and redirect to login
          localStorage.removeItem('token');
          localStorage.removeItem('tokenExpiresAt');
          window.location.href = '/login';
          throw new Error('Session expired. Please log in again.');
        }
      } catch (refreshError) {
        // Refresh failed, clear token and redirect to login
        localStorage.removeItem('token');
        localStorage.removeItem('tokenExpiresAt');
        window.location.href = '/login';
        throw new Error('Session expired. Please log in again.');
      }
    }
    
    if (!response.ok) {
      throw new Error(`API call failed: ${response.status} ${response.statusText}`);
    }
    
    return await response.json();
  } catch (error) {
    console.error('API call error:', error);
    throw error;
  }
};
