import React, { useState, useEffect } from 'react';
import { Smartphone, Shield, Activity, AlertTriangle, MapPin, Battery, Wifi, Globe, Settings, Eye, Download, RefreshCw, TrendingUp, Users, Clock, BarChart3, Navigation, HardDrive, Apps, Lock, Unlock, CheckCircle, XCircle, Zap, Filter, Search, Calendar, Target } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../ui/card';
import { Button } from '../ui/button';
import { Badge } from '../ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/tabs';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../ui/select';
import { Progress } from '../ui/progress';
import { Alert, AlertDescription } from '../ui/alert';

const MobileSecurity = () => {
  const [activeTab, setActiveTab] = useState('overview');
  const [selectedDevice, setSelectedDevice] = useState('all');
  const [selectedSeverity, setSelectedSeverity] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [devices, setDevices] = useState([]);
  const [securityEvents, setSecurityEvents] = useState([]);
  const [apps, setApps] = useState([]);
  const [locationEvents, setLocationEvents] = useState([]);
  const [threatIntel, setThreatIntel] = useState([]);
  const [isLoading, setIsLoading] = useState(false);

  // Sample data
  useEffect(() => {
    setDevices([
      {
        id: 'device-001',
        device_id: 'mobile-001',
        device_type: 'android',
        os_version: 'Android 13',
        app_version: '2.0.0',
        manufacturer: 'Samsung',
        model: 'Galaxy S23',
        is_rooted: false,
        is_encrypted: true,
        security_level: 'medium',
        last_seen: '2024-01-15T10:30:00Z',
        risk_score: 45.2,
        battery_level: 75.5,
        location: 'Office Floor 3',
        status: 'online',
        compliance_status: 'compliant',
        tags: ['corporate', 'managed'],
        metadata: {
          ip_address: '192.168.1.100',
          mac_address: 'AA:BB:CC:DD:EE:FF:00',
          storage_total: '256GB',
          storage_used: '128GB',
        },
      },
      {
        id: 'device-002',
        device_id: 'mobile-002',
        device_type: 'ios',
        os_version: 'iOS 17.1',
        app_version: '2.0.0',
        manufacturer: 'Apple',
        model: 'iPhone 15 Pro',
        is_rooted: true,
        is_encrypted: true,
        security_level: 'high',
        last_seen: '2024-01-15T09:45:00Z',
        risk_score: 82.3,
        battery_level: 45.8,
        location: 'Remote',
        status: 'online',
        compliance_status: 'non_compliant',
        tags: ['personal', 'byod'],
        metadata: {
          ip_address: '10.0.0.123',
          mac_address: 'BB:CC:DD:EE:FF:00:11:22',
          storage_total: '512GB',
          storage_used: '384GB',
        },
      },
      {
        id: 'device-003',
        device_id: 'mobile-003',
        device_type: 'android',
        os_version: 'Android 12',
        app_version: '2.0.0',
        manufacturer: 'Google',
        model: 'Pixel 7',
        is_rooted: false,
        is_encrypted: false,
        security_level: 'critical',
        last_seen: '2024-01-15T08:15:00Z',
        risk_score: 95.8,
        battery_level: 12.3,
        location: 'Unknown',
        status: 'offline',
        compliance_status: 'non_compliant',
        tags: ['lost', 'unmanaged'],
        metadata: {
          last_known_location: 'Public WiFi Cafe',
          ip_address: 'unknown',
        },
      },
    ]);

    setSecurityEvents([
      {
        id: 'event-001',
        device_id: 'mobile-003',
        event_type: 'malicious_app',
        severity: 'critical',
        description: 'Malicious app detected: TrojanSpyware',
        timestamp: '2024-01-15T08:15:00Z',
        app: {
          package_name: 'com.malware.spy',
          app_name: 'System Update',
          permissions: ['CAMERA', 'MICROPHONE', 'LOCATION', 'SMS'],
        },
        data: {
          threat_id: 'threat-001',
          risk_score: 95.8,
          confidence: 0.92,
        },
        status: 'active',
      },
      {
        id: 'event-002',
        device_id: 'mobile-002',
        event_type: 'suspicious_process',
        severity: 'high',
        description: 'Suspicious process detected: rootkit',
        timestamp: '2024-01-15T09:30:00Z',
        process: {
          pid: 1234,
          name: 'su',
          package_name: 'android',
          uid: 0,
          cpu_usage: 85.2,
          memory_usage: 92.1,
        },
        data: {
          risk_score: 78.5,
          confidence: 0.87,
        },
        status: 'investigating',
      },
      {
        id: 'event-003',
        device_id: 'mobile-001',
        event_type: 'location_anomaly',
        severity: 'medium',
        description: 'Device location anomaly detected: Unusual location pattern',
        timestamp: '2024-01-15T07:30:00Z',
        data: {
          latitude: 40.7589,
          longitude: -73.9855,
          accuracy: 15.2,
          risk_score: 65.3,
          confidence: 0.78,
          previous_locations: ['Office Floor 3', 'Office Floor 3'],
        },
        status: 'active',
      },
      {
        id: 'event-004',
        device_id: 'mobile-001',
        event_type: 'device_unencrypted',
        severity: 'high',
        description: 'Device encryption is disabled',
        timestamp: '2024-01-15T06:45:00Z',
        data: {
          previous_state: true,
          current_state: false,
        },
        status: 'active',
      },
    ]);

    setApps([
      {
        package_name: 'com.android.settings',
        app_name: 'Settings',
        version: '13',
        install_time: '2024-01-01T00:00:00Z',
        update_time: '2024-01-10T00:00:00Z',
        permissions: [],
        is_system: true,
        is_malicious: false,
        risk_score: 0.0,
        last_scanned: '2024-01-15T10:00:00Z',
        status: 'installed',
      },
      {
        package_name: 'com.example.social',
        app_name: 'Social Media App',
        version: '3.2.1',
        install_time: '2024-01-05T00:00:00Z',
        update_time: '2024-01-12T00:00:00Z',
        permissions: ['CAMERA', 'MICROPHONE', 'LOCATION', 'CONTACTS'],
        is_system: false,
        is_malicious: false,
        risk_score: 0.3,
        last_scanned: '2024-01-15T10:00:00Z',
        status: 'installed',
      },
      {
        package_name: 'com.malware.banking',
        app_name: 'Banking App',
        version: '1.5.0',
        install_time: '2024-01-10T00:00:00Z',
        update_time: '2024-01-14T00:00:00Z',
        permissions: ['INTERNET', 'SMS', 'CONTACTS', 'STORAGE'],
        is_system: false,
        is_malicious: true,
        risk_score: 0.95,
        last_scanned: '2024-01-15T10:00:00Z',
        status: 'installed',
      },
    ]);

    setLocationEvents([
      {
        id: 'loc-001',
        timestamp: '2024-01-15T08:00:00Z',
        latitude: 40.7128,
        longitude: -74.0060,
        accuracy: 10.5,
        event_type: 'update',
        risk_score: 0.2,
        context: { source: 'gps' },
      },
      {
        id: 'loc-002',
        timestamp: '2024-01-15T09:30:00Z',
        latitude: 40.7130,
        longitude: -74.0065,
        accuracy: 10.2,
        event_type: 'update',
        risk_score: 0.2,
        context: { source: 'gps' },
      },
      {
        id: 'loc-003',
        timestamp: '2024-01-15T07:30:00Z',
        latitude: 40.7589,
        longitude: -73.9855,
        accuracy: 15.2,
        event_type: 'anomaly',
        risk_score: 65.3,
        context: { 
          source: 'cellular',
          geofence_violation: true,
          geofence_name: 'Office Building',
        },
      },
      {
        id: 'loc-004',
        timestamp: '2024-01-14T18:00:00Z',
        latitude: 40.7589,
        longitude: -73.9855,
        accuracy: 500.0,
        event_type: 'anomaly',
        risk_score: 85.2,
        context: { 
          source: 'wifi',
          suspicious_network: 'PublicWiFi',
        },
      },
    ]);

    setThreatIntel([
      {
        id: 'threat-001',
        name: 'Android Banking Trojan',
        type: 'malware',
        platform: 'android',
        severity: 'critical',
        description: 'Banking trojan that steals credentials and financial data',
        indicators: [
          { type: 'hash', value: 'a1b2c3d4e5f678901234567890abcdef123456', description: 'SHA256 hash', confidence: 0.95 },
          { type: 'domain', value: 'malicious-banking.com', description: 'C2 server domain', confidence: 0.98 },
          { type: 'package', value: 'com.troj.banking', description: 'Malicious package name', confidence: 1.0 },
        ],
        first_seen: '2024-01-01T00:00:00Z',
        last_seen: '2024-01-15T08:00:00Z',
        affected_apps: ['com.bank.app', 'com.payment.app'],
        remediation: {
          type: 'remove_app',
          description: 'Uninstall malicious app and scan device',
          steps: ['Boot into safe mode', 'Uninstall malicious app', 'Run full security scan', 'Change passwords'],
          complexity: 'medium',
          estimated_time: '30 minutes',
          automated: false,
        },
        confidence: 0.95,
        source: 'internal_threat_intel',
        tags: ['banking', 'trojan', 'android', 'critical'],
      },
      {
        id: 'threat-002',
        name: 'iOS Spyware',
        type: 'spyware',
        platform: 'ios',
        severity: 'high',
        description: 'Spyware that monitors user activity and exfiltrates data',
        indicators: [
          { type: 'domain', value: 'spy.c2-server.com', description: 'C2 server domain', confidence: 0.87 },
          { type: 'certificate', value: 'invalid_cert', description: 'Invalid SSL certificate', confidence: 0.92 },
        ],
        first_seen: '2023-12-15T00:00:00Z',
        last_seen: '2024-01-10T00:00:00Z',
        affected_apps: ['com.spyware.monitor'],
        remediation: {
          type: 'update_os',
          description: 'Update to latest iOS version and revoke certificates',
          steps: ['Update iOS', 'Revoke certificates', 'Reset device', 'Change passwords'],
          complexity: 'low',
          estimated_time: '15 minutes',
          automated: true,
        },
        confidence: 0.87,
        source: 'vendor_advisory',
        tags: ['spyware', 'ios', 'monitoring'],
      },
    ]);
  }, []);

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
      case 'online': return <CheckCircle className="w-4 h-4 text-green-500" />;
      case 'offline': return <XCircle className="w-4 h-4 text-red-500" />;
      case 'active': return <AlertTriangle className="w-4 h-4 text-yellow-500" />;
      case 'investigating': return <Eye className="w-4 h-4 text-blue-500" />;
      default: return <Clock className="w-4 h-4 text-gray-500" />;
    }
  };

  const getDeviceIcon = (type) => {
    switch (type) {
      case 'android': return <Smartphone className="w-5 h-5 text-green-500" />;
      case 'ios': return <Smartphone className="w-5 h-5 text-blue-500" />;
      default: return <Smartphone className="w-5 h-5 text-gray-500" />;
    }
  };

  const handleRemoteCommand = async (deviceId, command) => {
    setIsLoading(true);
    // Simulate remote command
    setTimeout(() => {
      setIsLoading(false);
      setDevices(prev => prev.map(device => 
        device.id === deviceId 
          ? { ...device, status: command === 'lock' ? 'locked' : command === 'wipe' ? 'wiped' : 'online' }
          : device
      ));
    }, 2000);
  };

  const handleAppAction = async (packageName, action) => {
    setIsLoading(true);
    // Simulate app action
    setTimeout(() => {
      setIsLoading(false);
      if (action === 'uninstall') {
        setApps(prev => prev.filter(app => app.package_name !== packageName));
      } else if (action === 'quarantine') {
        setApps(prev => prev.map(app => 
          app.package_name === packageName 
            ? { ...app, status: 'quarantined' }
            : app
        ));
      }
    }, 1500);
  };

  return (
    <div className="p-6 space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold">Mobile Security</h1>
          <p className="text-muted-foreground">Comprehensive mobile device security monitoring</p>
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
            <CardTitle className="text-sm font-medium">Managed Devices</CardTitle>
            <Smartphone className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{devices.length}</div>
            <p className="text-xs text-muted-foreground">Total devices</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Security Events</CardTitle>
            <AlertTriangle className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{securityEvents.length}</div>
            <p className="text-xs text-muted-foreground">Last 24 hours</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Critical Devices</CardTitle>
            <Zap className="h-4 w-4 text-red-500" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-red-600">
              {devices.filter(d => d.risk_score > 80).length}
            </div>
            <p className="text-xs text-muted-foreground">High risk</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Compliance Rate</CardTitle>
            <Shield className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">
              {((devices.filter(d => d.compliance_status === 'compliant').length / devices.length) * 100).toFixed(0)}%
            </div>
            <p className="text-xs text-muted-foreground">Compliant</p>
          </CardContent>
        </Card>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-5">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="devices">Devices</TabsTrigger>
          <TabsTrigger value="events">Security Events</TabsTrigger>
          <TabsTrigger value="apps">Applications</TabsTrigger>
          <TabsTrigger value="location">Location</TabsTrigger>
          <TabsTrigger value="threats">Threat Intel</TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* High Risk Devices */}
            <Card>
              <CardHeader>
                <CardTitle>High Risk Devices</CardTitle>
                <CardDescription>Devices requiring immediate attention</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {devices
                  .filter(d => d.risk_score > 70)
                  .slice(0, 5)
                  .map((device) => (
                    <div key={device.id} className="border rounded-lg p-4">
                      <div className="flex justify-between items-start mb-4">
                        <div className="flex items-center gap-3">
                          {getDeviceIcon(device.device_type)}
                          <div>
                            <h3 className="font-medium">{device.model}</h3>
                            <p className="text-sm text-muted-foreground">
                              {device.os_version} • {device.tags.join(', ')}
                            </p>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <Badge className={getSeverityColor('critical')}>
                            Risk: {device.risk_score.toFixed(1)}
                          </Badge>
                          <Badge variant={device.status === 'online' ? 'default' : 'destructive'}>
                            {device.status}
                          </Badge>
                        </div>
                      </div>
                      
                      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm mb-4">
                        <div>
                          <span className="font-medium">Battery:</span>
                          <div className="text-muted-foreground">{device.battery_level}%</div>
                        </div>
                        <div>
                          <span className="font-medium">Location:</span>
                          <div className="text-muted-foreground">{device.location}</div>
                        </div>
                        <div>
                          <span className="font-medium">Status:</span>
                          <div className="text-muted-foreground">{device.compliance_status}</div>
                        </div>
                        <div>
                          <span className="font-medium">Last Seen:</span>
                          <div className="text-muted-foreground">
                            {new Date(device.last_seen).toLocaleString()}
                          </div>
                        </div>
                      </div>

                      {/* Device Actions */}
                      <div className="flex gap-2 mt-4">
                        <Button 
                          size="sm" 
                          variant={device.status === 'online' ? 'destructive' : 'default'}
                          onClick={() => handleRemoteCommand(device.device_id, 'lock')}
                          disabled={isLoading}
                        >
                          <Lock className="w-4 h-4 mr-2" />
                          Lock
                        </Button>
                        <Button 
                          size="sm" 
                          variant="outline"
                          onClick={() => handleRemoteCommand(device.device_id, 'wipe')}
                          disabled={isLoading}
                        >
                          <Shield className="w-4 h-4 mr-2" />
                          Wipe
                        </Button>
                        <Button size="sm" variant="outline">
                          <Settings className="w-4 h-4 mr-2" />
                          Configure
                        </Button>
                      </div>
                    </div>
                  ))}
              </CardContent>
            </Card>

            {/* Recent Security Events */}
            <Card>
              <CardHeader>
                <CardTitle>Recent Security Events</CardTitle>
                <CardDescription>Latest security alerts and incidents</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {securityEvents
                  .slice(0, 10)
                  .map((event) => (
                    <div key={event.id} className="border rounded-lg p-4">
                      <div className="flex justify-between items-start mb-2">
                        <div className="flex items-center gap-2">
                          <Badge className={getSeverityColor(event.severity)}>
                            {event.severity}
                          </Badge>
                          <span className="text-sm text-muted-foreground">
                            {new Date(event.timestamp).toLocaleString()}
                          </span>
                        </div>
                      </div>
                      <h4 className="font-medium mb-1">{event.description}</h4>
                      <div className="text-sm text-muted-foreground mb-2">
                        Device: {devices.find(d => d.device_id === event.device_id)?.model || 'Unknown'}
                      </div>
                      {event.app && (
                        <div className="text-sm text-muted-foreground">
                          App: {event.app.app_name}
                        </div>
                      )}
                      {event.process && (
                        <div className="text-sm text-muted-foreground">
                          Process: {event.process.name}
                        </div>
                      )}
                    </div>
                    
                    {/* Event Details */}
                    <div className="p-3 bg-muted rounded">
                      <h4 className="font-medium mb-2">Event Details</h4>
                      <div className="grid grid-cols-2 gap-4 text-sm">
                        {event.data && Object.entries(event.data).map(([key, value]) => (
                          <div>
                            <span className="font-medium">{key}:</span>
                            <div className="text-muted-foreground">{String(value)}</div>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="flex gap-2 mt-4">
                      <Button size="sm" variant="outline">
                        <Eye className="w-4 h-4 mr-2" />
                        Investigate
                      </Button>
                      <Button size="sm" variant="outline">
                        <Target className="w-4 h-4 mr-2" />
                        Create Ticket
                      </Button>
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Devices Tab */}
        <TabsContent value="devices" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Device Inventory</CardTitle>
              <CardDescription>Managed mobile devices and their security status</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex gap-4 mb-4">
                <div className="flex-1">
                  <input
                    type="text"
                    placeholder="Search devices..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="w-full p-2 border rounded"
                  />
                </div>
                <Select value={selectedDevice} onValueChange={setSelectedDevice}>
                  <SelectTrigger className="w-40">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Devices</SelectItem>
                    <SelectItem value="android">Android</SelectItem>
                    <SelectItem value="ios">iOS</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={selectedSeverity} onValueChange={setSelectedSeverity}>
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
                {devices
                  .filter(device => 
                    (selectedDevice === 'all' || device.device_type === selectedDevice) &&
                    (selectedSeverity === 'all' || 
                      (selectedSeverity === 'critical' && device.risk_score > 80) ||
                      (selectedSeverity === 'high' && device.risk_score > 60) ||
                      (selectedSeverity === 'medium' && device.risk_score > 40) ||
                      (selectedSeverity === 'low' && device.risk_score > 20) ||
                      (selectedSeverity === 'low' && device.risk_score > 0)
                    ) &&
                    (searchQuery === '' || device.model.toLowerCase().includes(searchQuery.toLowerCase()) || device.os_version.toLowerCase().includes(searchQuery.toLowerCase()))
                  )
                  .map((device) => (
                    <div key={device.id} className="border rounded-lg p-4">
                      <div className="flex justify-between items-start mb-4">
                        <div className="flex items-center gap-3">
                          {getDeviceIcon(device.device_type)}
                          <div>
                            <h3 className="font-medium">{device.model}</h3>
                            <p className="text-sm text-muted-foreground">
                              {device.os_version} • {device.tags.join(', ')}
                            </p>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <Badge className={getSeverityColor(device.risk_score > 80 ? 'critical' : device.risk_score > 60 ? 'high' : device.risk_score > 40 ? 'medium' : 'low')}>
                            Risk: {device.risk_score.toFixed(1)}
                          </Badge>
                          {getStatusIcon(device.status)}
                          <Badge variant={device.compliance_status === 'compliant' ? 'default' : 'destructive'}>
                            {device.compliance_status}
                          </Badge>
                        </div>
                      </div>
                      
                      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm mb-4">
                        <div>
                          <span className="font-medium">Device ID:</span>
                          <div className="text-muted-foreground">{device.device_id}</div>
                        </div>
                        <div>
                          <span className="font-medium">Battery:</span>
                          <div className="text-muted-foreground">{device.battery_level}%</div>
                        </div>
                        <div>
                          <span className="font-medium">Storage:</span>
                          <div className="text-muted-foreground">
                            {device.metadata?.storage_used || 'N/A'} / {device.metadata?.storage_total || 'N/A'}
                          </div>
                        </div>
                        <div>
                          <span className="font-medium">Location:</span>
                          <div className="text-muted-foreground">{device.location}</div>
                        </div>
                        <div>
                          <span className="font-medium">Rooted:</span>
                          <div className="text-muted-foreground">
                            {device.is_rooted ? 'Yes' : 'No'}
                          </div>
                        </div>
                        <div>
                          <span className="font-medium">Encrypted:</span>
                          <div className="text-muted-foreground">
                            {device.is_encrypted ? 'Yes' : 'No'}
                          </div>
                        </div>
                      </div>

                      {/* Device Actions */}
                      <div className="flex gap-2 mt-4">
                        <Button 
                          size="sm" 
                          onClick={() => handleRemoteCommand(device.device_id, 'lock')}
                          disabled={isLoading || device.status === 'offline'}
                        >
                          <Lock className="w-4 h-4 mr-2" />
                          Lock
                        </Button>
                        <Button size="sm" variant="outline">
                          <Navigation className="w-4 h-4 mr-2" />
                          Locate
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

        {/* Security Events Tab */}
        <TabsContent value="events" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Security Events</CardTitle>
              <CardDescription>Complete security event log and analysis</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {securityEvents.map((event) => (
                  <div key={event.id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-4">
                      <div className="flex items-center gap-2">
                        <Badge className={getSeverityColor(event.severity)}>
                          {event.severity}
                        </Badge>
                        <span className="text-sm text-muted-foreground">
                          {new Date(event.timestamp).toLocaleString()}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge variant={event.status === 'active' ? 'destructive' : 'secondary'}>
                          {event.status.replace('_', ' ')}
                        </Badge>
                      </div>
                    </div>
                    
                    <h4 className="font-medium mb-2">{event.description}</h4>
                    
                    <div className="text-sm text-muted-foreground mb-2">
                      <div className="grid grid-cols-2 gap-4">
                        <div>
                          <span className="font-medium">Device:</span>
                          <div className="text-muted-foreground">
                            {devices.find(d => d.device_id === event.device_id)?.model || 'Unknown'}
                          </div>
                        </div>
                        <div>
                          <span className="font-medium">Type:</span>
                          <div className="text-muted-foreground">{event.event_type}</div>
                        </div>
                        <div>
                          <span className="font-medium">Risk Score:</span>
                          <div className="text-muted-foreground">
                            {event.data?.risk_score ? event.data.risk_score.toFixed(2) : 'N/A'}
                          </div>
                        </div>
                      </div>
                    </div>

                    {/* Event Context */}
                    {event.data && Object.keys(event.data).length > 0 && (
                      <div className="p-3 bg-muted rounded">
                        <h4 className="font-medium mb-2">Event Context</h4>
                        <div className="grid grid-cols-2 gap-4 text-sm">
                          {Object.entries(event.data).map(([key, value]) => (
                            <div>
                              <span className="font-medium">{key}:</span>
                              <div className="text-muted-foreground">{String(value)}</div>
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

        {/* Applications Tab */}
        <TabsContent value="apps" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Mobile Applications</CardTitle>
              <CardDescription>Installed applications and security analysis</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {apps.map((app) => (
                  <div key={app.package_name} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-4">
                      <div className="flex items-center gap-3">
                        <div className="w-12 h-12 bg-gray-200 rounded flex items-center justify-center">
                          <Apps className="w-6 h-6 text-gray-600" />
                        </div>
                        <div>
                          <h3 className="font-medium">{app.app_name}</h3>
                          <p className="text-sm text-muted-foreground">
                            v{app.version} • {app.permissions.length} permissions
                          </p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge variant={app.is_malicious ? 'destructive' : app.status === 'quarantined' ? 'default' : 'secondary'}>
                          {app.is_malicious ? 'Malicious' : app.status}
                        </Badge>
                        <Badge variant="outline">
                          Risk: {(app.risk_score * 100).toFixed(0)}%
                        </Badge>
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm mb-4">
                      <div>
                        <span className="font-medium">Package:</span>
                        <div className="text-muted-foreground">{app.package_name}</div>
                      </div>
                      <div>
                        <span className="font-medium">Installed:</span>
                        <div className="text-muted-foreground">
                          {new Date(app.install_time).toLocaleDateString()}
                        </div>
                      </div>
                      <div>
                        <span className="font-medium">Updated:</span>
                        <div className="text-muted-foreground">
                          {new Date(app.update_time).toLocaleDateString()}
                        </div>
                      </div>
                      <div>
                        <span className="font-medium">Last Scanned:</span>
                        <div className="text-muted-foreground">
                          {new Date(app.last_scanned).toLocaleString()}
                        </div>
                      </div>
                    </div>

                    {/* App Actions */}
                    <div className="flex gap-2 mt-4">
                      {app.is_malicious && (
                        <Button 
                          size="sm" 
                          variant="destructive"
                          onClick={() => handleAppAction(app.package_name, 'uninstall')}
                          disabled={isLoading}
                        >
                          <Shield className="w-4 h-4 mr-2" />
                          Uninstall
                        </Button>
                      )}
                      {app.status === 'quarantined' && (
                        <Button 
                          size="sm" 
                          variant="outline"
                          onClick={() => handleAppAction(app.package_name, 'unquarantine')}
                          disabled={isLoading}
                        >
                          <Lock className="w-4 h-4 mr-2" />
                          Release from Quarantine
                        </Button>
                      )}
                      <Button size="sm" variant="outline">
                        <Eye className="w-4 h-4 mr-2" />
                        Details
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Location Tab */}
        <TabsContent value="location" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Location Tracking</CardTitle>
              <CardDescription>Device location history and geofence monitoring</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {locationEvents
                  .filter(event => event.event_type === 'anomaly')
                  .slice(0, 10)
                  .map((event) => (
                    <div key={event.id} className="border-l-4 border-l-red-500 pl-4 py-2">
                      <div className="flex justify-between items-start mb-2">
                        <div>
                          <h4 className="font-medium">Location Anomaly</h4>
                          <p className="text-sm text-muted-foreground">
                            {new Date(event.timestamp).toLocaleString()}
                          </p>
                        </div>
                        <Badge className={getSeverityColor(event.data?.risk_score > 70 ? 'critical' : 'high')}>
                          Risk: {event.data?.risk_score?.toFixed(1) || 'N/A'}
                        </Badge>
                      </div>
                      
                      <div className="text-sm mb-2">
                        <div className="grid grid-cols-2 gap-4">
                          <div>
                            <span className="font-medium">Location:</span>
                            <div className="text-muted-foreground">
                              {event.data?.latitude?.toFixed(6)}, {event.data?.longitude?.toFixed(6)}
                            </div>
                          </div>
                          <div>
                            <span className="font-medium">Accuracy:</span>
                            <div className="text-muted-foreground">{event.data?.accuracy?.toFixed(1)}m</div>
                          </div>
                          <div>
                            <span className="font-medium">Context:</span>
                            <div className="text-muted-foreground">
                              {event.context?.source || 'N/A'}
                            </div>
                          </div>
                        </div>
                      </div>
                    </div>
                  ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Threat Intel Tab */}
        <TabsContent value="threats" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Threat Intelligence</CardTitle>
              <CardDescription>Mobile threat database and intelligence feeds</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {threatIntel.map((threat) => (
                  <div key={threat.id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-4">
                      <div>
                        <h3 className="font-medium">{threat.name}</h3>
                        <p className="text-sm text-muted-foreground">
                          {threat.type} • {threat.platform} • {threat.severity}
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge className={getSeverityColor(threat.severity)}>
                          {threat.severity}
                        </Badge>
                        <Badge variant="outline">
                          {threat.confidence.toFixed(0)}% Confidence
                        </Badge>
                      </div>
                    </div>
                    
                    <p className="text-sm mb-4">{threat.description}</p>
                    
                    <div className="mb-4">
                      <h4 className="font-medium">Indicators</h4>
                      <div className="flex flex-wrap gap-1">
                        {threat.indicators.map((indicator, index) => (
                          <Badge key={index} variant="outline" className="text-xs">
                            {indicator.type}: {indicator.value}
                          </Badge>
                        ))}
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm mb-4">
                      <div>
                        <span className="font-medium">First Seen:</span>
                        <div className="text-muted-foreground">
                          {new Date(threat.first_seen).toLocaleDateString()}
                        </div>
                      </div>
                      <div>
                        <span className="font-medium">Last Seen:</span>
                        <div className="text-muted-foreground">
                          {new Date(threat.last_seen).toLocaleDateString()}
                        </div>
                      </div>
                      <div>
                        <span className="font-medium">Affected Apps:</span>
                        <div className="text-muted-foreground">
                          {threat.affected_apps?.join(', ') || 'None'}
                        </div>
                      </div>
                    </div>

                    <div className="mb-4">
                      <h4 className="font-medium">Remediation</h4>
                      <p className="text-sm mb-2">{threat.remediation?.description}</p>
                      <div className="text-sm">
                        <Badge variant="outline">{threat.remediation?.type}</Badge>
                        <span className="ml-2">
                          {threat.remediation?.complexity} • {threat.remediation?.estimated_time}
                        </span>
                      </div>
                    </div>

                    <div className="flex gap-2 mt-4">
                      <Button size="sm" variant="outline">
                        <Target className="w-4 h-4 mr-2" />
                        Create Response Plan
                      </Button>
                      <Button size="sm" variant="outline">
                        <Download className="w-4 h-4 mr-2" />
                        Export Details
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

export default MobileSecurity;
