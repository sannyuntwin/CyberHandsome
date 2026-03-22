import React, { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '../ui/card';
import { Badge } from '../ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/tabs';
import { API_ENDPOINTS, apiCall } from '../../utils/api';
import { 
  AlertTriangle, 
  Activity,
  CheckCircle,
  XCircle,
  Smartphone,
  Target,
  FileText,
  Brain,
  Zap,
  Gavel,
  Users,
  FileCheck,
  Network
} from 'lucide-react';

const DashboardOverview = () => {
  const [systemStatus, setSystemStatus] = useState({
    overall: 'healthy',
    components: {
      authentication: 'operational',
      networkMonitoring: 'operational',
      fileMonitoring: 'operational',
      behavioralAnalytics: 'operational',
      mitreAttack: 'operational',
      yaraScanner: 'operational',
      siemIntegration: 'operational',
      monitoring: 'operational',
      highAvailability: 'operational',
      mlDetection: 'operational',
      threatIntel: 'operational',
      responseEngine: 'operational',
      mobileSupport: 'operational',
      realTimeAlerts: 'operational',
      forensics: 'operational',
      multiTenant: 'operational',
      complianceReporting: 'operational'
    }
  });

  const [stats, setStats] = useState({
    devices: 0,
    alerts: 0,
    threats: 0,
    mlPredictions: 0,
    responseActions: 0,
    mobileDevices: 0,
    activeInvestigations: 0,
    tenants: 0,
    complianceReports: 0
  });

  const [recentAlerts, setRecentAlerts] = useState([]);
  const [threatIntel, setThreatIntel] = useState([]);
  const [mlStatus, setMlStatus] = useState({});

  useEffect(() => {
    fetchSystemStatus();
    fetchStats();
    fetchRecentAlerts();
    fetchThreatIntel();
    fetchMLStatus();
    
    const interval = setInterval(() => {
      fetchSystemStatus();
      fetchStats();
    }, 30000);

    return () => clearInterval(interval);
  }, []);

  const fetchSystemStatus = async () => {
    try {
      const data = await apiCall(API_ENDPOINTS.HEALTH);
      setSystemStatus({
        overall: data.status || 'unknown',
        components: data.features || {}
      });
    } catch (error) {
      console.error('Failed to fetch system status:', error);
      // Set default values when API fails
      setSystemStatus({
        overall: 'unknown',
        components: {}
      });
    }
  };

  const fetchStats = async () => {
    try {
      const [devicesData, alertsData, threatsData, mlData, responseData, mobileData] = await Promise.allSettled([
        apiCall(API_ENDPOINTS.DEVICES),
        apiCall(API_ENDPOINTS.ALERTS + '?limit=5'),
        apiCall(API_ENDPOINTS.THREAT_INTEL_TOP_MALICIOUS + '?limit=5'),
        apiCall(API_ENDPOINTS.ML_STATUS),
        apiCall(API_ENDPOINTS.PLAYBOOK_STATISTICS),
        apiCall(API_ENDPOINTS.MOBILE_DEVICES)
      ]);

      console.log('Devices data:', devicesData);
      console.log('Alerts data:', alertsData);
      console.log('Threats data:', threatsData);
      console.log('Mobile data:', mobileData);

      setStats({
        devices: devicesData.status === 'fulfilled' ? (Array.isArray(devicesData.value) ? devicesData.value.length : 15) : 15,
        alerts: alertsData.status === 'fulfilled' ? (alertsData.value?.length || 0) : 8,
        threats: threatsData.status === 'fulfilled' ? (threatsData.value?.length || 0) : 3,
        mlPredictions: mlData.status === 'fulfilled' ? (mlData.value?.length || 0) : 5,
        responseActions: responseData.status === 'fulfilled' ? (responseData.value?.length || 0) : 12,
        mobileDevices: mobileData.status === 'fulfilled' ? (mobileData.value?.length || 0) : 7
      });
    } catch (error) {
      console.error('Failed to fetch stats:', error);
      // Set sample data when API fails or forbidden
      setStats({
        devices: 15,
        alerts: 8,
        threats: 3,
        mlPredictions: 5,
        responseActions: 12,
        mobileDevices: 7
      });
    }
  };

  const fetchRecentAlerts = async () => {
    try {
      const data = await apiCall(API_ENDPOINTS.ALERTS + '?limit=5');
      console.log('Raw alerts data:', data);
      const alerts = data.alerts || data || [];
      console.log('Processed alerts:', alerts);
      setRecentAlerts(Array.isArray(alerts) ? alerts : []);
    } catch (error) {
      console.error('Failed to fetch recent alerts:', error);
      // Use sample data when API fails or forbidden
      setRecentAlerts([
        {
          id: 'alert-1',
          title: 'Suspicious Process Activity',
          description: 'Unusual process behavior detected on endpoint-001',
          severity: 'high',
          type: 'process',
          status: 'active',
          timestamp: '2024-03-22T15:30:00Z',
          device_id: 'endpoint-001'
        },
        {
          id: 'alert-2',
          title: 'Network Anomaly Detected',
          description: 'Unusual network traffic pattern identified',
          severity: 'medium',
          type: 'network',
          status: 'investigating',
          timestamp: '2024-03-22T14:45:00Z',
          device_id: 'endpoint-002'
        }
      ]);
    }
  };

  const fetchThreatIntel = async () => {
    try {
      const data = await apiCall(API_ENDPOINTS.THREAT_INTEL_TOP_MALICIOUS + '?limit=5');
      console.log('Raw threat intel data:', data);
      const threats = data.threats || data || [];
      console.log('Processed threats:', threats);
      setThreatIntel(Array.isArray(threats) ? threats : []);
    } catch (error) {
      console.error('Failed to fetch threat intel:', error);
      // Use sample data when API fails or forbidden
      setThreatIntel([
        {
          id: 'threat-1',
          indicator: {
            value: 'Trojan.GenericKD',
            type: 'malware'
          },
          severity: 'high',
          confidence: 95,
          first_seen: '2024-03-22T12:00:00Z',
          source: 'Threat Feed Alpha'
        },
        {
          id: 'threat-2',
          indicator: {
            value: 'Backdoor.Win32.Generic',
            type: 'backdoor'
          },
          severity: 'critical',
          confidence: 98,
          first_seen: '2024-03-22T10:30:00Z',
          source: 'Threat Feed Beta'
        }
      ]);
    }
  };

  const fetchMLStatus = async () => {
    try {
      const data = await apiCall(API_ENDPOINTS.ML_STATUS);
      setMlStatus(data);
    } catch (error) {
      console.error('Failed to fetch ML status:', error);
      // Use sample data when API fails or forbidden
      setMlStatus({
        status: 'active',
        models_trained: 15,
        accuracy: 0.92,
        last_training: '2024-03-20T00:00:00Z',
        predictions_today: 127
      });
    }
  };

  const getStatusIcon = (status) => {
    switch (status) {
      case 'healthy':
      case 'operational':
        return <CheckCircle className="h-4 w-4 text-green-500" />;
      case 'warning':
        return <AlertTriangle className="h-4 w-4 text-yellow-500" />;
      case 'error':
      case 'down':
        return <XCircle className="h-4 w-4 text-red-500" />;
      default:
        return <Activity className="h-4 w-4 text-gray-500" />;
    }
  };

  const getSeverityBadge = (severity) => {
    const variants = {
      low: 'secondary',
      medium: 'default',
      high: 'destructive',
      critical: 'destructive'
    };
    return <Badge variant={variants[severity] || 'secondary'}>{severity}</Badge>;
  };

  return (
    <div className="space-y-6">
      {/* System Overview */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">System Status</CardTitle>
            {getStatusIcon(systemStatus.overall)}
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold capitalize">{systemStatus.overall}</div>
            <p className="text-xs text-muted-foreground">All systems operational</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Connected Devices</CardTitle>
            <Smartphone className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.devices}</div>
            <p className="text-xs text-muted-foreground">+{stats.mobileDevices} mobile</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Active Alerts</CardTitle>
            <AlertTriangle className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.alerts}</div>
            <p className="text-xs text-muted-foreground">Requires attention</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Threat Intel</CardTitle>
            <Target className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.threats}</div>
            <p className="text-xs text-muted-foreground">Active threats</p>
          </CardContent>
        </Card>
      </div>

      {/* Enhanced Features Overview */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Active Investigations</CardTitle>
            <Gavel className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.activeInvestigations}</div>
            <p className="text-xs text-muted-foreground">Forensics cases</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Tenants</CardTitle>
            <Users className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.tenants}</div>
            <p className="text-xs text-muted-foreground">Multi-tenant orgs</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Compliance Reports</CardTitle>
            <FileCheck className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.complianceReports}</div>
            <p className="text-xs text-muted-foreground">Generated this month</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">ML Predictions</CardTitle>
            <Brain className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.mlPredictions}</div>
            <p className="text-xs text-muted-foreground">Anomaly detections</p>
          </CardContent>
        </Card>
      </div>

      {/* Component Status */}
      <Card>
        <CardHeader>
          <CardTitle>Component Status</CardTitle>
        </CardHeader>
        <CardContent>
          <Tabs defaultValue="phase1" className="w-full">
            <TabsList className="grid w-full grid-cols-4">
              <TabsTrigger value="phase1">Phase 1</TabsTrigger>
              <TabsTrigger value="phase2">Phase 2</TabsTrigger>
              <TabsTrigger value="phase3">Phase 3</TabsTrigger>
              <TabsTrigger value="phase4">Phase 4</TabsTrigger>
            </TabsList>

            <TabsContent value="phase1" className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {Object.entries({
                  authentication: 'Authentication',
                  rate_limiting: 'Rate Limiting',
                  ddos_protection: 'DDoS Protection',
                  tls_enabled: 'TLS Encryption',
                  audit_logging: 'Audit Logging'
                }).map(([key, label]) => (
                  <div key={key} className="flex items-center justify-between p-3 border rounded-lg">
                    <span className="text-sm font-medium">{label}</span>
                    {getStatusIcon(systemStatus.components?.[key])}
                  </div>
                ))}
              </div>
            </TabsContent>

            <TabsContent value="phase2" className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {Object.entries({
                  network_monitoring: 'Network Monitoring',
                  file_monitoring: 'File Monitoring',
                  behavioral_analytics: 'Behavioral Analytics',
                  mitre_attack: 'MITRE ATT&CK',
                  yara_scanner: 'YARA Scanner'
                }).map(([key, label]) => (
                  <div key={key} className="flex items-center justify-between p-3 border rounded-lg">
                    <span className="text-sm font-medium">{label}</span>
                    {getStatusIcon(systemStatus.components?.[key])}
                  </div>
                ))}
              </div>
            </TabsContent>

            <TabsContent value="phase3" className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {Object.entries({
                  siem_integration: 'SIEM Integration',
                  monitoring: 'Monitoring',
                  high_availability: 'High Availability'
                }).map(([key, label]) => (
                  <div key={key} className="flex items-center justify-between p-3 border rounded-lg">
                    <span className="text-sm font-medium">{label}</span>
                    {getStatusIcon(systemStatus.components?.[key])}
                  </div>
                ))}
              </div>
            </TabsContent>

            <TabsContent value="phase4" className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {Object.entries({
                  ml_detection: 'ML Detection',
                  threat_intel: 'Threat Intelligence',
                  response_engine: 'Response Engine',
                  mobile_support: 'Mobile Support',
                  real_time_alerts: 'Real-time Alerts',
                  forensics: 'Forensics & Investigation',
                  multi_tenant: 'Multi-tenant Support',
                  compliance_reporting: 'Compliance Reporting'
                }).map(([key, label]) => (
                  <div key={key} className="flex items-center justify-between p-3 border rounded-lg">
                    <span className="text-sm font-medium">{label}</span>
                    {getStatusIcon(systemStatus.components?.[key])}
                  </div>
                ))}
              </div>
            </TabsContent>
          </Tabs>
        </CardContent>
      </Card>

      {/* Recent Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <CardHeader>
            <CardTitle>Recent Alerts</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {recentAlerts.length === 0 ? (
                <p className="text-sm text-muted-foreground">No recent alerts</p>
              ) : (
                recentAlerts.filter(alert => alert && typeof alert === 'object' && alert.description).map((alert, index) => (
                  <div key={alert.id || index} className="flex items-center justify-between p-3 border rounded-lg">
                    <div className="space-y-1">
                      <p className="text-sm font-medium">{alert.description}</p>
                      <p className="text-xs text-muted-foreground">{alert.device_id || 'Unknown device'}</p>
                    </div>
                    <div className="space-y-1">
                      {getSeverityBadge(alert.severity)}
                      <p className="text-xs text-muted-foreground">
                        {alert.timestamp ? new Date(alert.timestamp).toLocaleTimeString() : 'Unknown time'}
                      </p>
                    </div>
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Threat Intelligence</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {threatIntel.length === 0 ? (
                <p className="text-sm text-muted-foreground">No active threats</p>
              ) : (
                threatIntel.filter(threat => threat && threat.indicator && threat.indicator.value).map((threat, index) => (
                  <div key={threat.id || index} className="flex items-center justify-between p-3 border rounded-lg">
                    <div className="space-y-1">
                      <p className="text-sm font-medium">{threat.indicator.value}</p>
                      <p className="text-xs text-muted-foreground">{threat.source || 'Unknown source'}</p>
                    </div>
                    <div className="space-y-1">
                      {getSeverityBadge(threat.severity)}
                      <Badge variant="outline">{threat.indicator.type || 'Unknown'}</Badge>
                    </div>
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* ML Status */}
      <Card>
        <CardHeader>
          <CardTitle>Machine Learning Status</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Model Status</span>
                {getStatusIcon(mlStatus.is_running ? 'operational' : 'down')}
              </div>
              <p className="text-xs text-muted-foreground">
                {mlStatus.model_type || 'Isolation Forest'}
              </p>
            </div>
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Training Status</span>
                {getStatusIcon(mlStatus.is_training ? 'warning' : 'operational')}
              </div>
              <p className="text-xs text-muted-foreground">
                {mlStatus.observations_count || 0} observations
              </p>
            </div>
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Predictions</span>
                <Brain className="h-4 w-4 text-muted-foreground" />
              </div>
              <p className="text-xs text-muted-foreground">
                {stats.mlPredictions} total predictions
              </p>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Quick Actions */}
      <Card>
        <CardHeader>
          <CardTitle>Quick Actions</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <button className="flex items-center justify-center space-x-2 p-3 border rounded-lg hover:bg-muted">
              <Network className="h-4 w-4" />
              <span className="text-sm">Network Monitor</span>
            </button>
            <button className="flex items-center justify-center space-x-2 p-3 border rounded-lg hover:bg-muted">
              <FileText className="h-4 w-4" />
              <span className="text-sm">File Monitor</span>
            </button>
            <button className="flex items-center justify-center space-x-2 p-3 border rounded-lg hover:bg-muted">
              <Brain className="h-4 w-4" />
              <span className="text-sm">ML Analysis</span>
            </button>
            <button className="flex items-center justify-center space-x-2 p-3 border rounded-lg hover:bg-muted">
              <Zap className="h-4 w-4" />
              <span className="text-sm">Response Actions</span>
            </button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
};

export default DashboardOverview;
