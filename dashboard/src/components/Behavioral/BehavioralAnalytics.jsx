import React, { useState, useEffect } from 'react';
import { Users, Activity, AlertTriangle, TrendingUp, Brain, Target, Clock, MapPin, Device, Network, FileText, BarChart3, Eye, Settings, Download, Filter, Search, Calendar, Shield, UserCheck, Zap, Database, Cpu } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../ui/card';
import { Button } from '../ui/button';
import { Badge } from '../ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/tabs';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../ui/select';
import { Progress } from '../ui/progress';
import { Alert, AlertDescription } from '../ui/alert';
import { Input } from '../ui/input';

const EnhancedUEBA = () => {
  const [activeTab, setActiveTab] = useState('overview');
  const [selectedUser, setSelectedUser] = useState('all');
  const [selectedRiskLevel, setSelectedRiskLevel] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [userProfiles, setUserProfiles] = useState([]);
  const [entityProfiles, setEntityProfiles] = useState([]);
  const [anomalies, setAnomalies] = useState([]);
  const [peerGroups, setPeerGroups] = useState([]);
  const [riskModels, setRiskModels] = useState([]);
  const [isLoading, setIsLoading] = useState(false);

  // Sample data
  useEffect(() => {
    setUserProfiles([
      {
        user_id: 'user001',
        username: 'john.doe',
        department: 'Engineering',
        role: 'Senior Developer',
        risk_score: 75.5,
        risk_trend: [
          { timestamp: '2024-01-15T08:00:00Z', risk_score: 45.2, events: 12 },
          { timestamp: '2024-01-15T12:00:00Z', risk_score: 52.8, events: 18 },
          { timestamp: '2024-01-15T16:00:00Z', risk_score: 68.3, events: 25 },
          { timestamp: '2024-01-15T20:00:00Z', risk_score: 75.5, events: 31 },
        ],
        baseline: {
          login_hours: Array(24).fill(0),
          login_days: ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'],
          typical_session: 480, // 8 hours
          access_frequency: { 'file_server': 45, 'database': 23, 'api': 67 },
          command_frequency: { 'git': 12, 'npm': 8, 'code': 45 },
          network_destinations: { 'github.com': 23, 'company.com': 45, 'api.service.com': 12 },
          data_volume: { read_bytes_per_hour: 1024000, write_bytes_per_hour: 512000 },
        },
        activity_patterns: {
          'temporal-001': {
            pattern_id: 'temporal-001',
            type: 'temporal',
            description: 'Early morning login pattern',
            frequency: 15,
            confidence: 0.85,
            last_seen: '2024-01-15T07:30:00Z',
            risk_level: 'low',
          },
          'behavioral-001': {
            pattern_id: 'behavioral-001',
            type: 'behavioral',
            description: 'Frequent code compilation',
            frequency: 23,
            confidence: 0.92,
            last_seen: '2024-01-15T14:20:00Z',
            risk_level: 'low',
          },
        },
        anomalies: [
          {
            anomaly_id: 'anom-001',
            anomaly_type: 'unusual_login_time',
            severity: 'medium',
            confidence: 0.78,
            description: 'Login detected at unusual time (3:45 AM)',
            timestamp: '2024-01-15T03:45:00Z',
            risk_score: 65.2,
            baseline_deviation: 2.3,
            indicators: ['unusual_time', 'off_hours_access'],
            mitre_technique: 'T1078.004',
            status: 'investigating',
          },
        ],
        peer_group_id: 'engineering-peer-group',
        last_login: '2024-01-15T09:15:00Z',
        login_frequency: {
          daily_average: 1.2,
          weekly_average: 6.0,
          monthly_average: 24.5,
          last_login: '2024-01-15T09:15:00Z',
          unusual_logins: ['2024-01-15T03:45:00Z'],
        },
        network_behavior: {
          connections_per_hour: 15.5,
          data_volume_per_hour: 2048000,
          unique_destinations: 23,
          protocol_distribution: { 'HTTPS': 45, 'SSH': 12, 'DNS': 23 },
          risky_connections: [
            {
              destination_ip: '192.168.1.100',
              destination_port: 443,
              protocol: 'HTTPS',
              bytes_transferred: 1048576,
              risk_score: 75.2,
              timestamp: '2024-01-15T11:30:00Z',
            },
          ],
        },
      },
      {
        user_id: 'user002',
        username: 'jane.smith',
        department: 'Finance',
        role: 'Financial Analyst',
        risk_score: 32.8,
        risk_trend: [
          { timestamp: '2024-01-15T08:00:00Z', risk_score: 28.5, events: 8 },
          { timestamp: '2024-01-15T12:00:00Z', risk_score: 30.2, events: 12 },
          { timestamp: '2024-01-15T16:00:00Z', risk_score: 31.5, events: 15 },
          { timestamp: '2024-01-15T20:00:00Z', risk_score: 32.8, events: 18 },
        ],
        baseline: {
          login_hours: Array(24).fill(0),
          login_days: ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'],
          typical_session: 420, // 7 hours
          access_frequency: { 'accounting_system': 35, 'database': 28, 'reports': 45 },
          command_frequency: { 'excel': 15, 'outlook': 22, 'erp': 18 },
          network_destinations: { 'company.com': 35, 'bank.com': 12, 'partner.com': 8 },
          data_volume: { read_bytes_per_hour: 512000, write_bytes_per_hour: 256000 },
        },
        activity_patterns: {
          'temporal-002': {
            pattern_id: 'temporal-002',
            type: 'temporal',
            description: 'Regular work hours access',
            frequency: 22,
            confidence: 0.91,
            last_seen: '2024-01-15T09:00:00Z',
            risk_level: 'low',
          },
        },
        anomalies: [],
        peer_group_id: 'finance-peer-group',
        last_login: '2024-01-15T08:45:00Z',
        login_frequency: {
          daily_average: 1.0,
          weekly_average: 5.0,
          monthly_average: 20.0,
          last_login: '2024-01-15T08:45:00Z',
          unusual_logins: [],
        },
        network_behavior: {
          connections_per_hour: 8.2,
          data_volume_per_hour: 768000,
          unique_destinations: 12,
          protocol_distribution: { 'HTTPS': 35, 'RDP': 8, 'DNS': 12 },
          risky_connections: [],
        },
      },
    ]);

    setEntityProfiles([
      {
        entity_id: 'proc001',
        entity_type: 'process',
        name: 'chrome.exe',
        risk_score: 25.3,
        baseline: {
          execution_frequency: { 'chrome.exe': 45, 'update.exe': 2 },
          resource_usage: { cpu_usage: 15.2, memory_usage: 25.8, disk_usage: 5.1 },
          network_activity: { connections_per_hour: 12.5, bytes_transferred: 1048576 },
          file_operations: { reads_per_hour: 25, writes_per_hour: 8, deletes_per_hour: 1 },
        },
        activity_patterns: {
          'resource-001': {
            pattern_id: 'resource-001',
            type: 'resource',
            description: 'Regular memory usage pattern',
            frequency: 30,
            confidence: 0.88,
            last_seen: '2024-01-15T14:00:00Z',
            risk_level: 'low',
          },
        },
        anomalies: [
          {
            anomaly_id: 'anom-proc-001',
            anomaly_type: 'unusual_resource_usage',
            severity: 'high',
            confidence: 0.85,
            description: 'Process showing unusual CPU usage spike',
            timestamp: '2024-01-15T15:30:00Z',
            risk_score: 82.5,
            baseline_deviation: 3.2,
            indicators: ['high_cpu', 'memory_leak'],
            status: 'active',
          },
        ],
        last_activity: '2024-01-15T16:45:00Z',
      },
    ]);

    setAnomalies([
      {
        anomaly_id: 'anom-001',
        user_id: 'user001',
        anomaly_type: 'unusual_login_time',
        severity: 'medium',
        confidence: 0.78,
        description: 'Login detected at unusual time (3:45 AM)',
        timestamp: '2024-01-15T03:45:00Z',
        risk_score: 65.2,
        baseline_deviation: 2.3,
        indicators: ['unusual_time', 'off_hours_access'],
        mitre_technique: 'T1078.004',
        status: 'investigating',
      },
      {
        anomaly_id: 'anom-002',
        entity_id: 'proc001',
        anomaly_type: 'unusual_resource_usage',
        severity: 'high',
        confidence: 0.85,
        description: 'Process showing unusual CPU usage spike',
        timestamp: '2024-01-15T15:30:00Z',
        risk_score: 82.5,
        baseline_deviation: 3.2,
        indicators: ['high_cpu', 'memory_leak'],
        status: 'active',
      },
      {
        anomaly_id: 'anom-003',
        user_id: 'user003',
        anomaly_type: 'data_exfiltration',
        severity: 'critical',
        confidence: 0.92,
        description: 'Unusual large data transfer detected',
        timestamp: '2024-01-15T11:20:00Z',
        risk_score: 95.8,
        baseline_deviation: 4.5,
        indicators: ['large_transfer', 'unusual_destination', 'off_hours'],
        mitre_technique: 'T1041',
        status: 'active',
      },
    ]);

    setPeerGroups([
      {
        group_id: 'engineering-peer-group',
        name: 'Engineering Department',
        criteria: 'department',
        user_ids: ['user001', 'user003', 'user004', 'user005', 'user006'],
        baseline: {
          avg_login_time: 510, // 8.5 hours
          avg_session_length: 480, // 8 hours
          avg_data_access: 2048000, // 2MB
          common_commands: ['git', 'npm', 'code', 'docker'],
          risk_distribution: { 'low': 75, 'medium': 20, 'high': 5 },
        },
        created_at: '2024-01-01T00:00:00Z',
        last_updated: '2024-01-15T16:00:00Z',
      },
      {
        group_id: 'finance-peer-group',
        name: 'Finance Department',
        criteria: 'department',
        user_ids: ['user002', 'user007', 'user008'],
        baseline: {
          avg_login_time: 420, // 7 hours
          avg_session_length: 420, // 7 hours
          avg_data_access: 768000, // 768KB
          common_commands: ['excel', 'outlook', 'erp'],
          risk_distribution: { 'low': 90, 'medium': 8, 'high': 2 },
        },
        created_at: '2024-01-01T00:00:00Z',
        last_updated: '2024-01-15T16:00:00Z',
      },
    ]);

    setRiskModels([
      {
        model_id: 'user-behavior-isolation-forest',
        name: 'User Behavior Isolation Forest',
        type: 'isolation_forest',
        version: '1.0',
        features: ['login_frequency', 'session_duration', 'data_access_volume', 'command_diversity', 'network_connections'],
        threshold: 0.7,
        accuracy: 0.85,
        last_trained: '2024-01-08T00:00:00Z',
        is_active: true,
      },
      {
        model_id: 'insider-threat-lstm',
        name: 'Insider Threat LSTM',
        type: 'lstm',
        version: '1.0',
        features: ['temporal_sequence', 'behavioral_drift', 'anomaly_frequency', 'risk_escalation'],
        threshold: 0.8,
        accuracy: 0.82,
        last_trained: '2024-01-12T00:00:00Z',
        is_active: true,
      },
      {
        model_id: 'entity-behavior-neural-network',
        name: 'Entity Behavior Neural Network',
        type: 'neural_network',
        version: '1.0',
        features: ['resource_usage', 'execution_pattern', 'network_behavior', 'file_operations'],
        threshold: 0.75,
        accuracy: 0.88,
        last_trained: '2024-01-10T00:00:00Z',
        is_active: true,
      },
    ]);
  }, []);

  const getRiskColor = (score) => {
    if (score >= 80) return 'text-red-600 bg-red-100';
    if (score >= 60) return 'text-orange-600 bg-orange-100';
    if (score >= 40) return 'text-yellow-600 bg-yellow-100';
    return 'text-green-600 bg-green-100';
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
      case 'active': return <AlertTriangle className="w-4 h-4 text-red-500" />;
      case 'investigating': return <Eye className="w-4 h-4 text-yellow-500" />;
      case 'resolved': return <UserCheck className="w-4 h-4 text-green-500" />;
      default: return <Clock className="w-4 h-4 text-gray-500" />;
    }
  };

  const handleInvestigateAnomaly = async (anomalyId) => {
    setIsLoading(true);
    // Simulate investigation
    setTimeout(() => {
      setIsLoading(false);
      setAnomalies(prev => prev.map(a => 
        a.anomaly_id === anomalyId 
          ? { ...a, status: 'investigating' }
          : a
      ));
    }, 1000);
  };

  const handleRetrainModel = async (modelId) => {
    setIsLoading(true);
    // Simulate model retraining
    setTimeout(() => {
      setIsLoading(false);
      setRiskModels(prev => prev.map(m => 
        m.model_id === modelId 
          ? { ...m, last_trained: new Date().toISOString(), accuracy: Math.min(m.accuracy + 0.02, 0.95) }
          : m
      ));
    }, 3000);
  };

  return (
    <div className="p-6 space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold">Enhanced UEBA</h1>
          <p className="text-muted-foreground">User and Entity Behavior Analytics with ML-powered anomaly detection</p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => {}}>
            <Download className="w-4 h-4 mr-2" />
            Export Report
          </Button>
          <Button onClick={() => {}}>
            <Brain className="w-4 h-4 mr-2" />
            Retrain Models
          </Button>
        </div>
      </div>

      {/* Quick Stats */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">User Profiles</CardTitle>
            <Users className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{userProfiles.length}</div>
            <p className="text-xs text-muted-foreground">Active users</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Active Anomalies</CardTitle>
            <AlertTriangle className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{anomalies.filter(a => a.status === 'active').length}</div>
            <p className="text-xs text-muted-foreground">Require attention</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Risk Models</CardTitle>
            <Brain className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{riskModels.filter(m => m.is_active).length}</div>
            <p className="text-xs text-muted-foreground">Active models</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Avg Risk Score</CardTitle>
            <TrendingUp className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">
              {(userProfiles.reduce((sum, user) => sum + user.risk_score, 0) / userProfiles.length).toFixed(1)}
            </div>
            <p className="text-xs text-muted-foreground">User average</p>
          </CardContent>
        </Card>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-5">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="users">User Profiles</TabsTrigger>
          <TabsTrigger value="entities">Entities</TabsTrigger>
          <TabsTrigger value="anomalies">Anomalies</TabsTrigger>
          <TabsTrigger value="models">Risk Models</TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* High Risk Users */}
            <Card>
              <CardHeader>
                <CardTitle>High Risk Users</CardTitle>
                <CardDescription>Users with elevated risk scores</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {userProfiles
                  .filter(user => user.risk_score > 60)
                  .slice(0, 5)
                  .map((user) => (
                    <div key={user.user_id} className="flex items-center justify-between p-3 border rounded-lg">
                      <div className="flex items-center gap-3">
                        <Users className="w-5 h-5" />
                        <div>
                          <div className="font-medium">{user.username}</div>
                          <div className="text-sm text-muted-foreground">{user.department}</div>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge className={getRiskColor(user.risk_score)}>
                          {user.risk_score.toFixed(1)}
                        </Badge>
                        <Badge variant="outline">{user.role}</Badge>
                      </div>
                    </div>
                  ))}
              </CardContent>
            </Card>

            {/* Recent Anomalies */}
            <Card>
              <CardHeader>
                <CardTitle>Recent Anomalies</CardTitle>
                <CardDescription>Latest behavioral anomalies detected</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {anomalies.slice(0, 5).map((anomaly) => (
                  <div key={anomaly.anomaly_id} className="border rounded-lg p-3">
                    <div className="flex justify-between items-start mb-2">
                      <div className="flex items-center gap-2">
                        <Badge className={getSeverityColor(anomaly.severity)}>
                          {anomaly.severity}
                        </Badge>
                        <span className="text-sm text-muted-foreground">
                          {new Date(anomaly.timestamp).toLocaleString()}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        {getStatusIcon(anomaly.status)}
                        <Badge variant={anomaly.status === 'active' ? 'destructive' : 'secondary'}>
                          {anomaly.status}
                        </Badge>
                      </div>
                    </div>
                    <h4 className="font-medium mb-1">{anomaly.description}</h4>
                    <div className="flex justify-between items-center text-sm">
                      <span>Risk Score: {anomaly.risk_score.toFixed(1)}</span>
                      {anomaly.mitre_technique && (
                        <Badge variant="outline">{anomaly.mitre_technique}</Badge>
                      )}
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* User Profiles Tab */}
        <TabsContent value="users" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>User Behavior Profiles</CardTitle>
              <CardDescription>Comprehensive user behavior analysis and risk assessment</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {userProfiles.map((user) => (
                  <div key={user.user_id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-4">
                      <div className="flex items-center gap-3">
                        <Users className="w-5 h-5" />
                        <div>
                          <h3 className="font-medium">{user.username}</h3>
                          <p className="text-sm text-muted-foreground">
                            {user.department} • {user.role}
                          </p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge className={getRiskColor(user.risk_score)}>
                          Risk: {user.risk_score.toFixed(1)}
                        </Badge>
                        <Badge variant="outline">{user.peer_group_id}</Badge>
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm mb-4">
                      <div>
                        <span className="font-medium">Last Login:</span>
                        <div className="text-muted-foreground">
                          {new Date(user.last_login).toLocaleString()}
                        </div>
                      </div>
                      <div>
                        <span className="font-medium">Session Duration:</span>
                        <div className="text-muted-foreground">
                          {Math.floor(user.baseline.typical_session / 60)}h {user.baseline.typical_session % 60}m
                        </div>
                      </div>
                      <div>
                        <span className="font-medium">Access Frequency:</span>
                        <div className="text-muted-foreground">
                          {user.login_frequency.daily_average.toFixed(1)}/day
                        </div>
                      </div>
                      <div>
                        <span className="font-medium">Anomalies:</span>
                        <div className="text-muted-foreground">
                          {user.anomalies.length} detected
                        </div>
                      </div>
                    </div>

                    {/* Risk Trend Chart */}
                    <div className="mb-4">
                      <h4 className="font-medium mb-2">Risk Trend (24h)</h4>
                      <div className="h-32 flex items-end space-x-1">
                        {user.risk_trend.map((point, index) => (
                          <div key={index} className="flex-1 bg-blue-500 relative group cursor-pointer">
                            <div 
                              className="w-full bg-blue-500 transition-all duration-200 group-hover:bg-blue-600"
                              style={{ height: `${(point.risk_score / 100) * 100}%` }}
                              title={`${new Date(point.timestamp).toLocaleTimeString()}: ${point.risk_score.toFixed(1)}`}
                            />
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Activity Patterns */}
                    <div>
                      <h4 className="font-medium mb-2">Activity Patterns</h4>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                        {Object.values(user.activity_patterns).map((pattern) => (
                          <div key={pattern.pattern_id} className="p-2 bg-muted rounded text-sm">
                            <div className="font-medium">{pattern.description}</div>
                            <div className="text-muted-foreground">
                              Confidence: {(pattern.confidence * 100).toFixed(0)}% • Frequency: {pattern.frequency}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Entities Tab */}
        <TabsContent value="entities" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Entity Behavior Profiles</CardTitle>
              <CardDescription>Non-user entity behavior monitoring and analysis</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {entityProfiles.map((entity) => (
                  <div key={entity.entity_id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-4">
                      <div className="flex items-center gap-3">
                        <Cpu className="w-5 h-5" />
                        <div>
                          <h3 className="font-medium">{entity.name}</h3>
                          <p className="text-sm text-muted-foreground">
                            {entity.entity_type.toUpperCase()} • Last activity: {new Date(entity.last_activity).toLocaleString()}
                          </p>
                        </div>
                      </div>
                      <Badge className={getRiskColor(entity.risk_score)}>
                        Risk: {entity.risk_score.toFixed(1)}
                      </Badge>
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm mb-4">
                      <div>
                        <span className="font-medium">Type:</span>
                        <div className="text-muted-foreground">{entity.entity_type}</div>
                      </div>
                      <div>
                        <span className="font-medium">CPU Usage:</span>
                        <div className="text-muted-foreground">
                          {entity.baseline.resource_usage.cpu_usage.toFixed(1)}%
                        </div>
                      </div>
                      <div>
                        <span className="font-medium">Memory:</span>
                        <div className="text-muted-foreground">
                          {entity.baseline.resource_usage.memory_usage.toFixed(1)}%
                        </div>
                      </div>
                      <div>
                        <span className="font-medium">Connections:</span>
                        <div className="text-muted-foreground">
                          {entity.baseline.network_activity.connections_per_hour.toFixed(1)}/hr
                        </div>
                      </div>
                    </div>

                    {/* Anomalies */}
                    {entity.anomalies.length > 0 && (
                      <div>
                        <h4 className="font-medium mb-2">Recent Anomalies</h4>
                        <div className="space-y-2">
                          {entity.anomalies.slice(0, 3).map((anomaly) => (
                            <div key={anomaly.anomaly_id} className="p-2 bg-yellow-50 border border-yellow-200 rounded text-sm">
                              <div className="flex justify-between items-start">
                                <div>
                                  <div className="font-medium">{anomaly.description}</div>
                                  <div className="text-muted-foreground">
                                    {new Date(anomaly.timestamp).toLocaleString()}
                                  </div>
                                </div>
                                <Badge className={getSeverityColor(anomaly.severity)}>
                                  {anomaly.severity}
                                </Badge>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Anomalies Tab */}
        <TabsContent value="anomalies" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Behavioral Anomalies</CardTitle>
              <CardDescription>Detected anomalies and security events</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex gap-4 mb-4">
                <div className="flex-1">
                  <Input
                    placeholder="Search anomalies..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                </div>
                <Select value={selectedRiskLevel} onValueChange={setSelectedRiskLevel}>
                  <SelectTrigger className="w-32">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Risk</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              
              <div className="space-y-4">
                {anomalies.map((anomaly) => (
                  <div key={anomaly.anomaly_id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-4">
                      <div>
                        <h3 className="font-medium mb-1">{anomaly.description}</h3>
                        <p className="text-sm text-muted-foreground">
                          {anomaly.user_id ? `User: ${anomaly.user_id}` : `Entity: ${anomaly.entity_id}`}
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge className={getSeverityColor(anomaly.severity)}>
                          {anomaly.severity}
                        </Badge>
                        {getStatusIcon(anomaly.status)}
                        <Badge variant={anomaly.status === 'active' ? 'destructive' : 'secondary'}>
                          {anomaly.status}
                        </Badge>
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm mb-4">
                      <div>
                        <span className="font-medium">Risk Score:</span>
                        <div className="text-muted-foreground">{anomaly.risk_score.toFixed(1)}</div>
                      </div>
                      <div>
                        <span className="font-medium">Confidence:</span>
                        <div className="text-muted-foreground">{(anomaly.confidence * 100).toFixed(0)}%</div>
                      </div>
                      <div>
                        <span className="font-medium">Deviation:</span>
                        <div className="text-muted-foreground">{anomaly.baseline_deviation.toFixed(2)}σ</div>
                      </div>
                      <div>
                        <span className="font-medium">Time:</span>
                        <div className="text-muted-foreground">
                          {new Date(anomaly.timestamp).toLocaleString()}
                        </div>
                      </div>
                    </div>
                    
                    {/* Indicators */}
                    <div className="mb-4">
                      <h4 className="font-medium mb-2">Indicators</h4>
                      <div className="flex flex-wrap gap-1">
                        {anomaly.indicators.map((indicator, index) => (
                          <Badge key={index} variant="secondary" className="text-xs">
                            {indicator}
                          </Badge>
                        ))}
                      </div>
                    </div>
                    
                    {anomaly.mitre_technique && (
                      <div className="mb-4">
                        <Badge variant="outline">
                          <Target className="w-3 h-3 mr-1" />
                          MITRE: {anomaly.mitre_technique}
                        </Badge>
                      </div>
                    )}
                    
                    <div className="flex gap-2">
                      <Button 
                        size="sm" 
                        onClick={() => handleInvestigateAnomaly(anomaly.anomaly_id)}
                        disabled={anomaly.status === 'investigating' || isLoading}
                      >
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

        {/* Risk Models Tab */}
        <TabsContent value="models" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Machine Learning Risk Models</CardTitle>
              <CardDescription>Active ML models for anomaly detection</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {riskModels.map((model) => (
                  <div key={model.model_id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-4">
                      <div>
                        <h3 className="font-medium">{model.name}</h3>
                        <p className="text-sm text-muted-foreground">
                          {model.type.toUpperCase()} • Version {model.version}
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge variant={model.is_active ? 'default' : 'secondary'}>
                          {model.is_active ? 'Active' : 'Inactive'}
                        </Badge>
                        <Badge variant="outline">
                          Accuracy: {(model.accuracy * 100).toFixed(1)}%
                        </Badge>
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm mb-4">
                      <div>
                        <span className="font-medium">Threshold:</span>
                        <div className="text-muted-foreground">{model.threshold}</div>
                      </div>
                      <div>
                        <span className="font-medium">Features:</span>
                        <div className="text-muted-foreground">{model.features.length}</div>
                      </div>
                      <div>
                        <span className="font-medium">Last Trained:</span>
                        <div className="text-muted-foreground">
                          {new Date(model.last_trained).toLocaleDateString()}
                        </div>
                      </div>
                      <div>
                        <span className="font-medium">Type:</span>
                        <div className="text-muted-foreground">{model.type}</div>
                      </div>
                    </div>
                    
                    {/* Features */}
                    <div className="mb-4">
                      <h4 className="font-medium mb-2">Features</h4>
                      <div className="flex flex-wrap gap-1">
                        {model.features.map((feature, index) => (
                          <Badge key={index} variant="secondary" className="text-xs">
                            {feature}
                          </Badge>
                        ))}
                      </div>
                    </div>
                    
                    <div className="flex gap-2">
                      <Button 
                        size="sm" 
                        onClick={() => handleRetrainModel(model.model_id)}
                        disabled={isLoading}
                      >
                        <Brain className={`w-4 h-4 mr-2 ${isLoading ? 'animate-pulse' : ''}`} />
                        Retrain Model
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
      </Tabs>
    </div>
  );
};

export default EnhancedUEBA;
