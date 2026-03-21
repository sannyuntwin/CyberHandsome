import React, { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '../ui/card';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/tabs';
import { 
  Smartphone, 
  Shield, 
  Activity, 
  AlertTriangle,
  CheckCircle,
  Wifi,
  Lock,
  Unlock,
  Package,
  Network,
  Battery,
  MapPin,
  Clock,
  Eye,
  Settings
} from 'lucide-react';

const MobileDashboard = () => {
  const [devices, setDevices] = useState([]);
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [deviceEvents, setDeviceEvents] = useState([]);
  const [deviceApps, setDeviceApps] = useState([]);
  const [deviceNetwork, setDeviceNetwork] = useState([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetchMobileDevices();
  }, []);

  useEffect(() => {
    if (selectedDevice) {
      fetchDeviceEvents(selectedDevice);
      fetchDeviceApps(selectedDevice);
      fetchDeviceNetwork(selectedDevice);
    }
  }, [selectedDevice]);

  const fetchMobileDevices = async () => {
    setLoading(true);
    try {
      const response = await fetch('/api/protected/mobile/devices');
      const data = await response.json();
      setDevices(data.devices || []);
      if (data.devices && data.devices.length > 0) {
        setSelectedDevice(data.devices[0].device_id);
      }
    } catch (error) {
      console.error('Failed to fetch mobile devices:', error);
    } finally {
      setLoading(false);
    }
  };

  const fetchDeviceEvents = async (deviceId) => {
    try {
      const response = await fetch(`/api/protected/mobile/devices/${deviceId}/events`);
      const data = await response.json();
      setDeviceEvents(data.events || []);
    } catch (error) {
      console.error('Failed to fetch device events:', error);
    }
  };

  const fetchDeviceApps = async (deviceId) => {
    try {
      const response = await fetch(`/api/protected/mobile/devices/${deviceId}/apps`);
      const data = await response.json();
      setDeviceApps(data.apps || []);
    } catch (error) {
      console.error('Failed to fetch device apps:', error);
    }
  };

  const fetchDeviceNetwork = async (deviceId) => {
    try {
      const response = await fetch(`/api/protected/mobile/devices/${deviceId}/network`);
      const data = await response.json();
      setDeviceNetwork(data.network || []);
    } catch (error) {
      console.error('Failed to fetch device network:', error);
    }
  };

  const getSecurityLevelColor = (level) => {
    const colors = {
      high: 'text-green-600',
      medium: 'text-yellow-600',
      low: 'text-red-600'
    };
    return colors[level] || 'text-gray-600';
  };

  const getSecurityLevelBadge = (level) => {
    const variants = {
      high: 'default',
      medium: 'secondary',
      low: 'destructive'
    };
    return <Badge variant={variants[level] || 'secondary'}>{level}</Badge>;
  };

  const getEventSeverityIcon = (severity) => {
    switch (severity) {
      case 'critical':
        return <AlertTriangle className="h-4 w-4 text-red-500" />;
      case 'high':
        return <AlertTriangle className="h-4 w-4 text-orange-500" />;
      case 'medium':
        return <AlertTriangle className="h-4 w-4 text-yellow-500" />;
      default:
        return <Activity className="h-4 w-4 text-blue-500" />;
    }
  };

  const getNetworkTypeIcon = (type) => {
    switch (type) {
      case 'wifi':
        return <Wifi className="h-4 w-4 text-blue-500" />;
      case 'cellular':
        return <Network className="h-4 w-4 text-green-500" />;
      default:
        return <Network className="h-4 w-4 text-gray-500" />;
    }
  };

  const getDeviceStats = () => {
    const total = devices.length;
    const secure = devices.filter(d => d.security_level === 'high').length;
    const atRisk = devices.filter(d => d.security_level === 'low').length;
    const encrypted = devices.filter(d => d.is_encrypted).length;
    
    return { total, secure, atRisk, encrypted };
  };

  const stats = getDeviceStats();

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Mobile Endpoints</h1>
          <p className="text-muted-foreground">Monitor and secure mobile devices</p>
        </div>
        <div className="flex space-x-2">
          <Button onClick={() => fetchMobileDevices()} variant="outline">
            <Activity className="h-4 w-4 mr-2" />
            Refresh
          </Button>
          <Button>
            <Smartphone className="h-4 w-4 mr-2" />
            Add Device
          </Button>
        </div>
      </div>

      {/* Statistics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Total Devices</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.total}</div>
            <p className="text-xs text-muted-foreground">Active endpoints</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Secure</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-green-600">{stats.secure}</div>
            <p className="text-xs text-muted-foreground">High security level</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">At Risk</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-red-600">{stats.atRisk}</div>
            <p className="text-xs text-muted-foreground">Low security level</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Encrypted</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-blue-600">{stats.encrypted}</div>
            <p className="text-xs text-muted-foreground">Device encryption</p>
          </CardContent>
        </Card>
      </div>

      {/* Device List and Details */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Device List */}
        <Card>
          <CardHeader>
            <CardTitle>Devices ({devices.length})</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {devices.length === 0 ? (
                <div className="text-center py-8">
                  <Smartphone className="h-12 w-12 text-muted-foreground mx-auto" />
                  <p className="text-muted-foreground mt-2">No mobile devices found</p>
                </div>
              ) : (
                devices.map((device, index) => (
                  <div 
                    key={index} 
                    className={`p-3 border rounded-lg cursor-pointer transition-colors ${
                      selectedDevice === device.device_id ? 'bg-muted border-primary' : 'hover:bg-muted'
                    }`}
                    onClick={() => setSelectedDevice(device.device_id)}
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-3">
                        <Smartphone className="h-5 w-5 text-muted-foreground" />
                        <div>
                          <h3 className="font-medium">{device.model}</h3>
                          <p className="text-sm text-muted-foreground">{device.os_version}</p>
                        </div>
                      </div>
                      <div className="flex items-center space-x-2">
                        {device.is_encrypted ? (
                          <Lock className="h-4 w-4 text-green-500" />
                        ) : (
                          <Unlock className="h-4 w-4 text-red-500" />
                        )}
                        {getSecurityLevelBadge(device.security_level)}
                      </div>
                    </div>
                    <div className="flex items-center justify-between mt-2">
                      <span className="text-xs text-muted-foreground">
                        Last seen: {new Date(device.last_seen).toLocaleString()}
                      </span>
                      {device.is_rooted && (
                        <Badge variant="destructive" className="text-xs">Rooted</Badge>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>

        {/* Device Details */}
        <div className="lg:col-span-2 space-y-6">
          {selectedDevice ? (
            <>
              {/* Device Info */}
              <Card>
                <CardHeader>
                  <CardTitle>Device Information</CardTitle>
                </CardHeader>
                <CardContent>
                  {devices
                    .filter(d => d.device_id === selectedDevice)
                    .map(device => (
                      <div key={device.device_id} className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div className="space-y-2">
                          <div className="flex items-center space-x-2">
                            <Smartphone className="h-4 w-4 text-muted-foreground" />
                            <span className="text-sm font-medium">Device:</span>
                            <span className="text-sm">{device.model}</span>
                          </div>
                          <div className="flex items-center space-x-2">
                            <Shield className="h-4 w-4 text-muted-foreground" />
                            <span className="text-sm font-medium">OS:</span>
                            <span className="text-sm">{device.os_version}</span>
                          </div>
                          <div className="flex items-center space-x-2">
                            <MapPin className="h-4 w-4 text-muted-foreground" />
                            <span className="text-sm font-medium">Manufacturer:</span>
                            <span className="text-sm">{device.manufacturer}</span>
                          </div>
                        </div>
                        <div className="space-y-2">
                          <div className="flex items-center space-x-2">
                            {device.is_encrypted ? (
                              <Lock className="h-4 w-4 text-green-500" />
                            ) : (
                              <Unlock className="h-4 w-4 text-red-500" />
                            )}
                            <span className="text-sm font-medium">Encryption:</span>
                            <span className={`text-sm ${getSecurityLevelColor(device.is_encrypted ? 'high' : 'low')}`}>
                              {device.is_encrypted ? 'Enabled' : 'Disabled'}
                            </span>
                          </div>
                          <div className="flex items-center space-x-2">
                            <Shield className="h-4 w-4 text-muted-foreground" />
                            <span className="text-sm font-medium">Security:</span>
                            <span className={`text-sm font-medium ${getSecurityLevelColor(device.security_level)}`}>
                              {device.security_level}
                            </span>
                          </div>
                          {device.is_rooted && (
                            <div className="flex items-center space-x-2">
                              <AlertTriangle className="h-4 w-4 text-red-500" />
                              <span className="text-sm font-medium text-red-500">Rooted Device</span>
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                </CardContent>
              </Card>

              {/* Device Details Tabs */}
              <Card>
                <CardHeader>
                  <CardTitle>Device Details</CardTitle>
                </CardHeader>
                <CardContent>
                  <Tabs defaultValue="events" className="w-full">
                    <TabsList>
                      <TabsTrigger value="events">Security Events</TabsTrigger>
                      <TabsTrigger value="apps">Applications</TabsTrigger>
                      <TabsTrigger value="network">Network</TabsTrigger>
                    </TabsList>

                    <TabsContent value="events" className="space-y-4">
                      <div className="space-y-4">
                        {deviceEvents.length === 0 ? (
                          <div className="text-center py-8">
                            <Activity className="h-12 w-12 text-muted-foreground mx-auto" />
                            <p className="text-muted-foreground mt-2">No security events</p>
                          </div>
                        ) : (
                          deviceEvents.map((event, index) => (
                            <div key={index} className="flex items-center justify-between p-3 border rounded-lg">
                              <div className="flex items-center space-x-3">
                                {getEventSeverityIcon(event.severity)}
                                <div>
                                  <h4 className="font-medium">{event.event_type}</h4>
                                  <p className="text-sm text-muted-foreground">{event.description}</p>
                                  <p className="text-xs text-muted-foreground">
                                    {new Date(event.timestamp).toLocaleString()}
                                  </p>
                                </div>
                              </div>
                              <Badge variant="outline">{event.severity}</Badge>
                            </div>
                          ))
                        )}
                      </div>
                    </TabsContent>

                    <TabsContent value="apps" className="space-y-4">
                      <div className="space-y-4">
                        {deviceApps.length === 0 ? (
                          <div className="text-center py-8">
                            <Package className="h-12 w-12 text-muted-foreground mx-auto" />
                            <p className="text-muted-foreground mt-2">No applications found</p>
                          </div>
                        ) : (
                          deviceApps.map((app, index) => (
                            <div key={index} className="flex items-center justify-between p-3 border rounded-lg">
                              <div className="flex items-center space-x-3">
                                <Package className="h-5 w-5 text-muted-foreground" />
                                <div>
                                  <h4 className="font-medium">{app.app_name}</h4>
                                  <p className="text-sm text-muted-foreground">{app.package_name}</p>
                                  <p className="text-xs text-muted-foreground">
                                    Version {app.version} • {app.permissions.length} permissions
                                  </p>
                                </div>
                              </div>
                              <div className="flex items-center space-x-2">
                                {app.is_malicious && (
                                  <Badge variant="destructive">Malicious</Badge>
                                )}
                                <Badge variant="outline">
                                  Risk: {Math.round(app.risk_score * 100)}%
                                </Badge>
                              </div>
                            </div>
                          ))
                        )}
                      </div>
                    </TabsContent>

                    <TabsContent value="network" className="space-y-4">
                      <div className="space-y-4">
                        {deviceNetwork.length === 0 ? (
                          <div className="text-center py-8">
                            <Network className="h-12 w-12 text-muted-foreground mx-auto" />
                            <p className="text-muted-foreground mt-2">No network information</p>
                          </div>
                        ) : (
                          deviceNetwork.map((network, index) => (
                            <div key={index} className="flex items-center justify-between p-3 border rounded-lg">
                              <div className="flex items-center space-x-3">
                                {getNetworkTypeIcon(network.type)}
                                <div>
                                  <h4 className="font-medium">{network.ssid || network.type}</h4>
                                  <p className="text-sm text-muted-foreground">{network.ip_address}</p>
                                  <p className="text-xs text-muted-foreground">
                                    Signal: {network.signal_strength} dBm
                                  </p>
                                </div>
                              </div>
                              <div className="flex items-center space-x-2">
                                <Badge variant={network.state === 'connected' ? 'default' : 'secondary'}>
                                  {network.state}
                                </Badge>
                                <Badge variant="outline">{network.type}</Badge>
                              </div>
                            </div>
                          ))
                        )}
                      </div>
                    </TabsContent>
                  </Tabs>
                </CardContent>
              </Card>
            </>
          ) : (
            <Card>
              <CardContent className="text-center py-8">
                <Smartphone className="h-12 w-12 text-muted-foreground mx-auto" />
                <p className="text-muted-foreground mt-2">Select a device to view details</p>
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
};

export default MobileDashboard;
