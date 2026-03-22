import React, { useState, useEffect } from 'react';
import { Cloud, Server, Database, Shield, AlertTriangle, CheckCircle, XCircle, Settings, Activity, Globe, Lock, Key, HardDrive, Network, RefreshCw, Eye, EyeOff, Download, Upload, Filter, Search, Calendar, TrendingUp, Users, FileText } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../ui/card';
import { Button } from '../ui/button';
import { Badge } from '../ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/tabs';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../ui/select';
import { Alert, AlertDescription } from '../ui/alert';
import { Progress } from '../ui/progress';

const CloudSecurity = () => {
  const [activeTab, setActiveTab] = useState('overview');
  const [selectedProvider, setSelectedProvider] = useState('all');
  const [selectedSeverity, setSelectedSeverity] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [providers, setProviders] = useState([]);
  const [monitors, setMonitors] = useState([]);
  const [policies, setPolicies] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [isLoading, setIsLoading] = useState(false);

  // Sample data
  useEffect(() => {
    setProviders([
      {
        id: 'aws-prod',
        name: 'AWS Production',
        type: 'aws',
        enabled: true,
        regions: ['us-east-1', 'us-west-2', 'eu-west-1'],
        services: ['EC2', 'S3', 'RDS', 'IAM'],
        status: 'connected',
        lastSync: '2024-01-15T10:30:00Z',
        resourceCount: 245,
        riskScore: 72
      },
      {
        id: 'azure-prod',
        name: 'Azure Production',
        type: 'azure',
        enabled: true,
        regions: ['eastus', 'westus2', 'westeurope'],
        services: ['Virtual Machines', 'Storage', 'SQL Database'],
        status: 'connected',
        lastSync: '2024-01-15T10:25:00Z',
        resourceCount: 189,
        riskScore: 68
      },
      {
        id: 'gcp-prod',
        name: 'GCP Production',
        type: 'gcp',
        enabled: false,
        regions: ['us-central1', 'us-west1'],
        services: ['Compute Engine', 'Cloud Storage'],
        status: 'disconnected',
        lastSync: '2024-01-14T15:45:00Z',
        resourceCount: 0,
        riskScore: 0
      }
    ]);

    setMonitors([
      {
        id: 'aws-iam-monitor',
        name: 'AWS IAM Security Monitor',
        providerId: 'aws-prod',
        type: 'iam',
        enabled: true,
        lastRun: '2024-01-15T10:15:00Z',
        nextRun: '2024-01-15T10:30:00Z',
        alertCount: 3,
        riskScore: 75,
        status: 'healthy'
      },
      {
        id: 'aws-s3-monitor',
        name: 'AWS S3 Security Monitor',
        providerId: 'aws-prod',
        type: 'storage',
        enabled: true,
        lastRun: '2024-01-15T10:00:00Z',
        nextRun: '2024-01-15T10:30:00Z',
        alertCount: 1,
        riskScore: 85,
        status: 'warning'
      },
      {
        id: 'azure-ad-monitor',
        name: 'Azure AD Security Monitor',
        providerId: 'azure-prod',
        type: 'iam',
        enabled: true,
        lastRun: '2024-01-15T10:10:00Z',
        nextRun: '2024-01-15T10:30:00Z',
        alertCount: 2,
        riskScore: 70,
        status: 'healthy'
      }
    ]);

    setPolicies([
      {
        id: 'aws-s3-public-policy',
        name: 'S3 Public Access Prevention',
        description: 'Prevent public access to S3 buckets',
        category: 'security',
        provider: 'aws',
        service: 's3',
        severity: 'high',
        autoRemediate: true,
        enabled: true,
        violations: 1,
        lastEvaluated: '2024-01-15T10:00:00Z'
      },
      {
        id: 'aws-iam-mfa-policy',
        name: 'IAM MFA Enforcement',
        description: 'Enforce MFA for IAM users with console access',
        category: 'security',
        provider: 'aws',
        service: 'iam',
        severity: 'high',
        autoRemediate: false,
        enabled: true,
        violations: 3,
        lastEvaluated: '2024-01-15T10:15:00Z'
      },
      {
        id: 'azure-mfa-policy',
        name: 'Azure MFA Enforcement',
        description: 'Enforce MFA for Azure AD users',
        category: 'security',
        provider: 'azure',
        service: 'aad',
        severity: 'high',
        autoRemediate: false,
        enabled: true,
        violations: 2,
        lastEvaluated: '2024-01-15T10:10:00Z'
      }
    ]);

    setAlerts([
      {
        id: 'alert-001',
        providerId: 'aws-prod',
        monitorId: 'aws-s3-monitor',
        type: 's3_public_bucket',
        severity: 'critical',
        title: 'Public S3 Bucket Detected',
        description: 'S3 bucket logs-bucket-prod has public read access',
        resource: {
          id: 'logs-bucket-prod',
          name: 'logs-bucket-prod',
          type: 'S3 Bucket',
          provider: 'aws',
          region: 'us-east-1',
          service: 'S3',
          owner: 'devops@example.com',
          riskScore: 95
        },
        timestamp: '2024-01-15T10:00:00Z',
        status: 'open',
        tags: ['s3', 'public-access', 'critical'],
        remediated: false
      },
      {
        id: 'alert-002',
        providerId: 'aws-prod',
        monitorId: 'aws-iam-monitor',
        type: 'iam_mfa_missing',
        severity: 'high',
        title: 'IAM User Missing MFA',
        description: 'IAM user john.doe@example.com does not have MFA enabled',
        resource: {
          id: 'AIDACKCEVSQ6C2EXAMPLE',
          name: 'john.doe@example.com',
          type: 'IAM User',
          provider: 'aws',
          region: 'global',
          service: 'IAM',
          owner: 'admin@example.com',
          riskScore: 75
        },
        timestamp: '2024-01-15T09:45:00Z',
        status: 'open',
        tags: ['iam', 'mfa', 'security'],
        remediated: false
      },
      {
        id: 'alert-003',
        providerId: 'azure-prod',
        monitorId: 'azure-ad-monitor',
        type: 'azure_ad_mfa_missing',
        severity: 'high',
        title: 'Azure AD User Missing MFA',
        description: 'Azure AD user jane.smith@example.com does not have MFA enabled',
        resource: {
          id: '12345678-abcd-efgh-ijkl-123456789012',
          name: 'jane.smith@example.com',
          type: 'Azure AD User',
          provider: 'azure',
          region: 'global',
          service: 'Azure AD',
          owner: 'admin@example.com',
          riskScore: 70
        },
        timestamp: '2024-01-15T09:30:00Z',
        status: 'investigating',
        tags: ['azure-ad', 'mfa', 'security'],
        remediated: false
      }
    ]);
  }, []);

  const getProviderIcon = (type) => {
    switch (type) {
      case 'aws': return <Cloud className="w-5 h-5 text-orange-500" />;
      case 'azure': return <Cloud className="w-5 h-5 text-blue-500" />;
      case 'gcp': return <Cloud className="w-5 h-5 text-red-500" />;
      default: return <Cloud className="w-5 h-5 text-gray-500" />;
    }
  };

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical': return 'bg-red-100 text-red-800 border-red-200';
      case 'high': return 'bg-orange-100 text-orange-800 border-orange-200';
      case 'medium': return 'bg-yellow-100 text-yellow-800 border-yellow-200';
      case 'low': return 'bg-green-100 text-green-800 border-green-200';
      default: return 'bg-gray-100 text-gray-800 border-gray-200';
    }
  };

  const getStatusIcon = (status) => {
    switch (status) {
      case 'connected': return <CheckCircle className="w-4 h-4 text-green-500" />;
      case 'disconnected': return <XCircle className="w-4 h-4 text-red-500" />;
      case 'healthy': return <CheckCircle className="w-4 h-4 text-green-500" />;
      case 'warning': return <AlertTriangle className="w-4 h-4 text-yellow-500" />;
      default: return <AlertTriangle className="w-4 h-4 text-gray-500" />;
    }
  };

  const getMonitorIcon = (type) => {
    switch (type) {
      case 'iam': return <Users className="w-5 h-5" />;
      case 'storage': return <HardDrive className="w-5 h-5" />;
      case 'compute': return <Server className="w-5 h-5" />;
      case 'network': return <Network className="w-5 h-5" />;
      case 'database': return <Database className="w-5 h-5" />;
      default: return <Shield className="w-5 h-5" />;
    }
  };

  const handleSyncProvider = async (providerId) => {
    setIsLoading(true);
    // Simulate API call
    setTimeout(() => {
      setIsLoading(false);
      // Update last sync time
      setProviders(prev => prev.map(p => 
        p.id === providerId 
          ? { ...p, lastSync: new Date().toISOString() }
          : p
      ));
    }, 2000);
  };

  const handleRemediateAlert = async (alertId) => {
    setIsLoading(true);
    // Simulate remediation
    setTimeout(() => {
      setIsLoading(false);
      setAlerts(prev => prev.map(a => 
        a.id === alertId 
          ? { ...a, status: 'resolved', remediated: true }
          : a
      ));
    }, 3000);
  };

  return (
    <div className="p-6 space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold">Cloud Security</h1>
          <p className="text-muted-foreground">Multi-cloud security monitoring and compliance</p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => {}}>
            <Download className="w-4 h-4 mr-2" />
            Export Report
          </Button>
          <Button onClick={() => {}}>
            <RefreshCw className="w-4 h-4 mr-2" />
            Refresh
          </Button>
        </div>
      </div>

      {/* Quick Stats */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Connected Providers</CardTitle>
            <Cloud className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{providers.filter(p => p.enabled).length}</div>
            <p className="text-xs text-muted-foreground">of {providers.length} total</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Active Monitors</CardTitle>
            <Activity className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{monitors.filter(m => m.enabled).length}</div>
            <p className="text-xs text-muted-foreground">Currently running</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Open Alerts</CardTitle>
            <AlertTriangle className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{alerts.filter(a => a.status === 'open').length}</div>
            <p className="text-xs text-muted-foreground">Require attention</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Risk Score</CardTitle>
            <TrendingUp className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">71.5</div>
            <p className="text-xs text-muted-foreground">Average risk level</p>
          </CardContent>
        </Card>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-5">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="providers">Providers</TabsTrigger>
          <TabsTrigger value="monitors">Monitors</TabsTrigger>
          <TabsTrigger value="policies">Policies</TabsTrigger>
          <TabsTrigger value="alerts">Alerts</TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Provider Status */}
            <Card>
              <CardHeader>
                <CardTitle>Provider Status</CardTitle>
                <CardDescription>Cloud provider connectivity and health</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {providers.map((provider) => (
                  <div key={provider.id} className="flex items-center justify-between p-3 border rounded-lg">
                    <div className="flex items-center gap-3">
                      {getProviderIcon(provider.type)}
                      <div>
                        <div className="font-medium">{provider.name}</div>
                        <div className="text-sm text-muted-foreground">
                          {provider.resourceCount} resources • {provider.regions.length} regions
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      {getStatusIcon(provider.status)}
                      <Badge variant={provider.enabled ? 'default' : 'secondary'}>
                        {provider.enabled ? 'Enabled' : 'Disabled'}
                      </Badge>
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>

            {/* Recent Alerts */}
            <Card>
              <CardHeader>
                <CardTitle>Recent Alerts</CardTitle>
                <CardDescription>Latest cloud security alerts</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {alerts.slice(0, 5).map((alert) => (
                  <div key={alert.id} className="border rounded-lg p-3">
                    <div className="flex justify-between items-start mb-2">
                      <div className="flex items-center gap-2">
                        <Badge className={getSeverityColor(alert.severity)}>
                          {alert.severity}
                        </Badge>
                        <span className="text-sm text-muted-foreground">
                          {new Date(alert.timestamp).toLocaleString()}
                        </span>
                      </div>
                      <Badge variant={alert.status === 'open' ? 'destructive' : 'secondary'}>
                        {alert.status}
                      </Badge>
                    </div>
                    <h4 className="font-medium mb-1">{alert.title}</h4>
                    <p className="text-sm text-muted-foreground mb-2">{alert.description}</p>
                    <div className="flex justify-between items-center">
                      <div className="text-sm">
                        <span className="font-medium">Resource:</span> {alert.resource.name}
                      </div>
                      {alert.remediated && (
                        <Badge variant="outline" className="text-green-600">
                          <CheckCircle className="w-3 h-3 mr-1" />
                          Remediated
                        </Badge>
                      )}
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Providers Tab */}
        <TabsContent value="providers" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Cloud Providers</CardTitle>
              <CardDescription>Connected cloud service providers</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {providers.map((provider) => (
                  <div key={provider.id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-4">
                      <div className="flex items-center gap-3">
                        {getProviderIcon(provider.type)}
                        <div>
                          <h3 className="font-medium">{provider.name}</h3>
                          <p className="text-sm text-muted-foreground">
                            {provider.type.toUpperCase()} • {provider.regions.join(', ')}
                          </p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        {getStatusIcon(provider.status)}
                        <Badge variant={provider.enabled ? 'default' : 'secondary'}>
                          {provider.enabled ? 'Enabled' : 'Disabled'}
                        </Badge>
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                      <div>
                        <span className="font-medium">Services:</span>
                        <div className="text-muted-foreground">{provider.services.join(', ')}</div>
                      </div>
                      <div>
                        <span className="font-medium">Resources:</span>
                        <div className="text-muted-foreground">{provider.resourceCount}</div>
                      </div>
                      <div>
                        <span className="font-medium">Risk Score:</span>
                        <div className="text-muted-foreground">{provider.riskScore}</div>
                      </div>
                      <div>
                        <span className="font-medium">Last Sync:</span>
                        <div className="text-muted-foreground">
                          {new Date(provider.lastSync).toLocaleString()}
                        </div>
                      </div>
                    </div>
                    
                    <div className="flex gap-2 mt-4">
                      <Button 
                        size="sm" 
                        onClick={() => handleSyncProvider(provider.id)}
                        disabled={isLoading}
                      >
                        <RefreshCw className={`w-4 h-4 mr-2 ${isLoading ? 'animate-spin' : ''}`} />
                        Sync
                      </Button>
                      <Button size="sm" variant="outline">
                        <Settings className="w-4 h-4 mr-2" />
                        Configure
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Monitors Tab */}
        <TabsContent value="monitors" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Security Monitors</CardTitle>
              <CardDescription>Active cloud security monitoring</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {monitors.map((monitor) => (
                  <div key={monitor.id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-4">
                      <div className="flex items-center gap-3">
                        {getMonitorIcon(monitor.type)}
                        <div>
                          <h3 className="font-medium">{monitor.name}</h3>
                          <p className="text-sm text-muted-foreground">
                            {monitor.type.toUpperCase()} • Provider: {providers.find(p => p.id === monitor.providerId)?.name}
                          </p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        {getStatusIcon(monitor.status)}
                        <Badge variant={monitor.enabled ? 'default' : 'secondary'}>
                          {monitor.enabled ? 'Enabled' : 'Disabled'}
                        </Badge>
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                      <div>
                        <span className="font-medium">Alerts:</span>
                        <div className="text-muted-foreground">{monitor.alertCount}</div>
                      </div>
                      <div>
                        <span className="font-medium">Risk Score:</span>
                        <div className="text-muted-foreground">{monitor.riskScore}</div>
                      </div>
                      <div>
                        <span className="font-medium">Last Run:</span>
                        <div className="text-muted-foreground">
                          {new Date(monitor.lastRun).toLocaleString()}
                        </div>
                      </div>
                      <div>
                        <span className="font-medium">Next Run:</span>
                        <div className="text-muted-foreground">
                          {new Date(monitor.nextRun).toLocaleString()}
                        </div>
                      </div>
                    </div>
                    
                    <div className="flex gap-2 mt-4">
                      <Button size="sm" variant="outline">
                        <Eye className="w-4 h-4 mr-2" />
                        View Details
                      </Button>
                      <Button size="sm" variant="outline">
                        <Settings className="w-4 h-4 mr-2" />
                        Configure
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Policies Tab */}
        <TabsContent value="policies" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Security Policies</CardTitle>
              <CardDescription>Cloud security and compliance policies</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {policies.map((policy) => (
                  <div key={policy.id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-4">
                      <div>
                        <h3 className="font-medium">{policy.name}</h3>
                        <p className="text-sm text-muted-foreground">{policy.description}</p>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge className={getSeverityColor(policy.severity)}>
                          {policy.severity}
                        </Badge>
                        <Badge variant={policy.enabled ? 'default' : 'secondary'}>
                          {policy.enabled ? 'Enabled' : 'Disabled'}
                        </Badge>
                        {policy.autoRemediate && (
                          <Badge variant="outline">
                            <Settings className="w-3 h-3 mr-1" />
                            Auto-remediate
                          </Badge>
                        )}
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                      <div>
                        <span className="font-medium">Provider:</span>
                        <div className="text-muted-foreground">{policy.provider.toUpperCase()}</div>
                      </div>
                      <div>
                        <span className="font-medium">Service:</span>
                        <div className="text-muted-foreground">{policy.service.toUpperCase()}</div>
                      </div>
                      <div>
                        <span className="font-medium">Violations:</span>
                        <div className="text-muted-foreground">{policy.violations}</div>
                      </div>
                      <div>
                        <span className="font-medium">Last Evaluated:</span>
                        <div className="text-muted-foreground">
                          {new Date(policy.lastEvaluated).toLocaleString()}
                        </div>
                      </div>
                    </div>
                    
                    <div className="flex gap-2 mt-4">
                      <Button size="sm" variant="outline">
                        <Eye className="w-4 h-4 mr-2" />
                        View Rules
                      </Button>
                      <Button size="sm" variant="outline">
                        <RefreshCw className="w-4 h-4 mr-2" />
                        Evaluate Now
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Alerts Tab */}
        <TabsContent value="alerts" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Security Alerts</CardTitle>
              <CardDescription>Cloud security alerts and incidents</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex gap-4 mb-4">
                <div className="flex-1">
                  <Input
                    placeholder="Search alerts..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                </div>
                <Select value={selectedProvider} onValueChange={setSelectedProvider}>
                  <SelectTrigger className="w-48">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Providers</SelectItem>
                    {providers.map(provider => (
                      <SelectItem key={provider.id} value={provider.id}>
                        {provider.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Select value={selectedSeverity} onValueChange={setSelectedSeverity}>
                  <SelectTrigger className="w-32">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Severity</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              
              <div className="space-y-4">
                {alerts.map((alert) => (
                  <div key={alert.id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-4">
                      <div className="flex items-center gap-3">
                        {getProviderIcon(providers.find(p => p.id === alert.providerId)?.type)}
                        <div>
                          <h3 className="font-medium">{alert.title}</h3>
                          <p className="text-sm text-muted-foreground">
                            {providers.find(p => p.id === alert.providerId)?.name} • {alert.resource.type}
                          </p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge className={getSeverityColor(alert.severity)}>
                          {alert.severity}
                        </Badge>
                        <Badge variant={alert.status === 'open' ? 'destructive' : 'secondary'}>
                          {alert.status}
                        </Badge>
                        {alert.remediated && (
                          <Badge variant="outline" className="text-green-600">
                            <CheckCircle className="w-3 h-3 mr-1" />
                            Remediated
                          </Badge>
                        )}
                      </div>
                    </div>
                    
                    <p className="text-sm mb-4">{alert.description}</p>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm mb-4">
                      <div>
                        <span className="font-medium">Resource:</span>
                        <div className="text-muted-foreground">{alert.resource.name}</div>
                      </div>
                      <div>
                        <span className="font-medium">Region:</span>
                        <div className="text-muted-foreground">{alert.resource.region}</div>
                      </div>
                      <div>
                        <span className="font-medium">Risk Score:</span>
                        <div className="text-muted-foreground">{alert.resource.riskScore}</div>
                      </div>
                      <div>
                        <span className="font-medium">Time:</span>
                        <div className="text-muted-foreground">
                          {new Date(alert.timestamp).toLocaleString()}
                        </div>
                      </div>
                    </div>
                    
                    <div className="flex flex-wrap gap-1 mb-4">
                      {alert.tags.map((tag, index) => (
                        <Badge key={index} variant="secondary" className="text-xs">
                          {tag}
                        </Badge>
                      ))}
                    </div>
                    
                    <div className="flex gap-2">
                      <Button 
                        size="sm" 
                        onClick={() => handleRemediateAlert(alert.id)}
                        disabled={alert.remediated || isLoading}
                      >
                        {alert.remediated ? (
                          <>
                            <CheckCircle className="w-4 h-4 mr-2" />
                            Remediated
                          </>
                        ) : (
                          <>
                            <Settings className="w-4 h-4 mr-2" />
                            Remediate
                          </>
                        )}
                      </Button>
                      <Button size="sm" variant="outline">
                        <Eye className="w-4 h-4 mr-2" />
                        Investigate
                      </Button>
                      <Button size="sm" variant="outline">
                        <FileText className="w-4 h-4 mr-2" />
                        Create Ticket
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
};

export default CloudSecurity;
