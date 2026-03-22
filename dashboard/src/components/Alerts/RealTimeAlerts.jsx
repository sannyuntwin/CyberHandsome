import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '../ui/card';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { Input } from '../ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../ui/select';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/tabs';
import { AlertTriangle, CheckCircle, Clock, XCircle, Filter, RefreshCw, Eye, Bell } from 'lucide-react';
import { API_ENDPOINTS, apiCall } from '../../utils/api';

const RealTimeAlerts = () => {
  const [alerts, setAlerts] = useState([]);
  const [filteredAlerts, setFilteredAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState({
    severity: 'all',
    status: 'all',
    type: 'all',
    search: ''
  });
  
  // WebSocket connection for real-time alerts (temporarily disabled)
  // const { lastMessage } = useWebSocket('ws://localhost:8081/api/v1/ws/alerts');
  const lastMessage = null; // Disabled for now

  useEffect(() => {
    fetchAlerts();
  }, []);

  useEffect(() => {
    if (lastMessage) {
      const newAlert = JSON.parse(lastMessage.data);
      setAlerts(prev => [newAlert, ...prev]);
    }
  }, [lastMessage]);

  const fetchAlerts = async () => {
    try {
      const data = await apiCall(API_ENDPOINTS.ALERTS);
      setAlerts(data.alerts || []);
    } catch (error) {
      console.error('Failed to fetch alerts:', error);
      // Use sample data when API fails or forbidden
      setAlerts([
        {
          id: '1',
          title: 'Suspicious Process Activity',
          description: 'Unusual process behavior detected on endpoint-001',
          severity: 'high',
          type: 'process',
          status: 'active',
          timestamp: '2024-03-22T15:30:00Z',
          device_id: 'endpoint-001',
          process_name: 'suspicious.exe'
        },
        {
          id: '2',
          title: 'Network Anomaly Detected',
          description: 'Unusual network traffic pattern identified',
          severity: 'medium',
          type: 'network',
          status: 'investigating',
          timestamp: '2024-03-22T14:45:00Z',
          device_id: 'endpoint-002',
          ip_address: '192.168.1.100'
        },
        {
          id: '3',
          title: 'File System Alert',
          description: 'Unauthorized file modification detected',
          severity: 'low',
          type: 'file',
          status: 'resolved',
          timestamp: '2024-03-22T13:20:00Z',
          device_id: 'endpoint-003'
        }
      ]);
    } finally {
      setLoading(false);
    }
  };

  const filterAlerts = useCallback(() => {
    let filtered = [...alerts];

    if (filter.severity !== 'all') {
      filtered = filtered.filter(alert => alert.severity === filter.severity);
    }

    if (filter.status !== 'all') {
      filtered = filtered.filter(alert => alert.status === filter.status);
    }

    if (filter.type !== 'all') {
      filtered = filtered.filter(alert => alert.type === filter.type);
    }

    if (filter.search) {
      filtered = filtered.filter(alert => 
        alert.title.toLowerCase().includes(filter.search.toLowerCase()) ||
        alert.description.toLowerCase().includes(filter.search.toLowerCase())
      );
    }

    setFilteredAlerts(filtered);
  }, [alerts, filter]);

  useEffect(() => {
    filterAlerts();
  }, [filterAlerts]);

  const updateAlertStatus = async (alertId, status) => {
    try {
      await fetch(`/api/alerts/${alertId}/status`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ status }),
      });

      setAlerts(prev => prev.map(alert => 
        alert.id === alertId ? { ...alert, status } : alert
      ));
    } catch (error) {
      console.error('Failed to update alert status:', error);
    }
  };

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical': return 'destructive';
      case 'high': return 'destructive';
      case 'medium': return 'default';
      case 'low': return 'secondary';
      default: return 'default';
    }
  };

  const getStatusIcon = (status) => {
    switch (status) {
      case 'resolved': return <CheckCircle className="h-4 w-4 text-green-500" />;
      case 'investigating': return <Clock className="h-4 w-4 text-yellow-500" />;
      case 'dismissed': return <XCircle className="h-4 w-4 text-gray-500" />;
      default: return <AlertTriangle className="h-4 w-4 text-red-500" />;
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <RefreshCw className="h-8 w-8 animate-spin" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Real-time Alerts</h1>
          <p className="text-muted-foreground">Monitor and manage security alerts in real-time</p>
        </div>
        <div className="flex items-center space-x-2">
          <Button variant="outline" onClick={fetchAlerts}>
            <RefreshCw className="h-4 w-4 mr-2" />
            Refresh
          </Button>
          <Button>
            <Bell className="h-4 w-4 mr-2" />
            Test Alert
          </Button>
        </div>
      </div>

      <Tabs defaultValue="active" className="w-full">
        <TabsList>
          <TabsTrigger value="active">Active Alerts ({alerts.filter(a => a.status === 'active').length})</TabsTrigger>
          <TabsTrigger value="all">All Alerts ({alerts.length})</TabsTrigger>
          <TabsTrigger value="resolved">Resolved ({alerts.filter(a => a.status === 'resolved').length})</TabsTrigger>
        </TabsList>

        <TabsContent value="all" className="space-y-4">
          {/* Filters */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center">
                <Filter className="h-5 w-5 mr-2" />
                Filters
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                <Input
                  placeholder="Search alerts..."
                  value={filter.search}
                  onChange={(e) => setFilter(prev => ({ ...prev, search: e.target.value }))}
                />
                <Select value={filter.severity} onValueChange={(value) => setFilter(prev => ({ ...prev, severity: value }))}>
                  <SelectTrigger>
                    <SelectValue placeholder="Severity" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Severities</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={filter.status} onValueChange={(value) => setFilter(prev => ({ ...prev, status: value }))}>
                  <SelectTrigger>
                    <SelectValue placeholder="Status" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Status</SelectItem>
                    <SelectItem value="active">Active</SelectItem>
                    <SelectItem value="investigating">Investigating</SelectItem>
                    <SelectItem value="resolved">Resolved</SelectItem>
                    <SelectItem value="dismissed">Dismissed</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={filter.type} onValueChange={(value) => setFilter(prev => ({ ...prev, type: value }))}>
                  <SelectTrigger>
                    <SelectValue placeholder="Type" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Types</SelectItem>
                    <SelectItem value="ml_detection">ML Detection</SelectItem>
                    <SelectItem value="threat_intel">Threat Intel</SelectItem>
                    <SelectItem value="response">Response</SelectItem>
                    <SelectItem value="system">System</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </CardContent>
          </Card>

          {/* Alerts List */}
          <div className="space-y-4">
            {filteredAlerts.length === 0 ? (
              <Card>
                <CardContent className="flex items-center justify-center h-32">
                  <p className="text-muted-foreground">No alerts found</p>
                </CardContent>
              </Card>
            ) : (
              filteredAlerts.map((alert) => (
                <Card key={alert.id} className="hover:shadow-md transition-shadow">
                  <CardContent className="p-6">
                    <div className="flex items-start justify-between">
                      <div className="flex-1">
                        <div className="flex items-center space-x-2 mb-2">
                          {getStatusIcon(alert.status)}
                          <h3 className="font-semibold">{alert.title}</h3>
                          <Badge variant={getSeverityColor(alert.severity)}>
                            {alert.severity}
                          </Badge>
                          <Badge variant="outline">{alert.type}</Badge>
                        </div>
                        <p className="text-muted-foreground mb-2">{alert.description}</p>
                        <div className="flex items-center space-x-4 text-sm text-muted-foreground">
                          <span>Device: {alert.device_id}</span>
                          <span>Time: {new Date(alert.created_at).toLocaleString()}</span>
                        </div>
                      </div>
                      <div className="flex items-center space-x-2">
                        <Button variant="outline" size="sm">
                          <Eye className="h-4 w-4 mr-1" />
                          View
                        </Button>
                        {alert.status === 'active' && (
                          <Button 
                            size="sm"
                            onClick={() => updateAlertStatus(alert.id, 'investigating')}
                          >
                            Investigate
                          </Button>
                        )}
                        {alert.status === 'investigating' && (
                          <Button 
                            size="sm"
                            onClick={() => updateAlertStatus(alert.id, 'resolved')}
                          >
                            Resolve
                          </Button>
                        )}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))
            )}
          </div>
        </TabsContent>

        <TabsContent value="active">
          <div className="space-y-4">
            {alerts.filter(a => a.status === 'active').map((alert) => (
              <Card key={alert.id}>
                <CardContent className="p-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <h3 className="font-semibold">{alert.title}</h3>
                      <p className="text-muted-foreground">{alert.description}</p>
                    </div>
                    <Button onClick={() => updateAlertStatus(alert.id, 'investigating')}>
                      Investigate
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="resolved">
          <div className="space-y-4">
            {alerts.filter(a => a.status === 'resolved').map((alert) => (
              <Card key={alert.id}>
                <CardContent className="p-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <h3 className="font-semibold">{alert.title}</h3>
                      <p className="text-muted-foreground">{alert.description}</p>
                    </div>
                    <Badge variant="secondary">Resolved</Badge>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
};

export default RealTimeAlerts;
