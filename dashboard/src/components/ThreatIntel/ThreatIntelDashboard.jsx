import React, { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '../ui/card';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { Input } from '../ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../ui/select';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/tabs';
import { 
  Target, 
  Search, 
  Filter, 
  Plus, 
  Edit, 
  Trash2,
  Shield,
  AlertTriangle,
  Activity,
  Globe,
  Download,
  RefreshCw
} from 'lucide-react';

const ThreatIntelDashboard = () => {
  const [threats, setThreats] = useState([]);
  const [filteredThreats, setFilteredThreats] = useState([]);
  const [searchTerm, setSearchTerm] = useState('');
  const [filterType, setFilterType] = useState('all');
  const [filterSeverity, setFilterSeverity] = useState('all');
  const [status, setStatus] = useState({});
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetchThreats();
    fetchStatus();
    
    const interval = setInterval(() => {
      fetchThreats();
      fetchStatus();
    }, 60000);

    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    filterThreats();
  }, [threats, searchTerm, filterType, filterSeverity]);

  const fetchThreats = async () => {
    setLoading(true);
    try {
      const response = await fetch('/api/protected/threat-intel/threats');
      const data = await response.json();
      setThreats(data.threats || []);
    } catch (error) {
      console.error('Failed to fetch threats:', error);
    } finally {
      setLoading(false);
    }
  };

  const fetchStatus = async () => {
    try {
      const response = await fetch('/api/protected/threat-intel/status');
      const data = await response.json();
      setStatus(data);
    } catch (error) {
      console.error('Failed to fetch status:', error);
    }
  };

  const filterThreats = () => {
    let filtered = threats;

    if (searchTerm) {
      filtered = filtered.filter(threat => 
        threat.indicator.value.toLowerCase().includes(searchTerm.toLowerCase()) ||
        threat.description.toLowerCase().includes(searchTerm.toLowerCase())
      );
    }

    if (filterType !== 'all') {
      filtered = filtered.filter(threat => threat.indicator.type === filterType);
    }

    if (filterSeverity !== 'all') {
      filtered = filtered.filter(threat => threat.severity === filterSeverity);
    }

    setFilteredThreats(filtered);
  };

  const addCustomThreat = async (threatData) => {
    try {
      const response = await fetch('/api/protected/threat-intel/threats', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(threatData)
      });
      
      if (response.ok) {
        fetchThreats();
        return true;
      }
    } catch (error) {
      console.error('Failed to add threat:', error);
    }
    return false;
  };

  const updateThreat = async (threatId, threatData) => {
    try {
      const response = await fetch(`/api/protected/threat-intel/threats/${threatId}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(threatData)
      });
      
      if (response.ok) {
        fetchThreats();
        return true;
      }
    } catch (error) {
      console.error('Failed to update threat:', error);
    }
    return false;
  };

  const removeThreat = async (threatId) => {
    try {
      const response = await fetch(`/api/protected/threat-intel/threats/${threatId}`, {
        method: 'DELETE'
      });
      
      if (response.ok) {
        fetchThreats();
        return true;
      }
    } catch (error) {
      console.error('Failed to remove threat:', error);
    }
    return false;
  };

  const testSIEMConnection = async () => {
    try {
      const response = await fetch('/api/protected/siem/test', {
        method: 'POST'
      });
      return response.ok;
    } catch (error) {
      console.error('Failed to test SIEM connection:', error);
      return false;
    }
  };

  const getSeverityColor = (severity) => {
    const colors = {
      low: 'bg-blue-100 text-blue-800',
      medium: 'bg-yellow-100 text-yellow-800',
      high: 'bg-orange-100 text-orange-800',
      critical: 'bg-red-100 text-red-800'
    };
    return colors[severity] || 'bg-gray-100 text-gray-800';
  };

  const getTypeIcon = (type) => {
    const icons = {
      ip: Globe,
      domain: Globe,
      url: Globe,
      hash: Shield,
      email: Activity
    };
    return icons[type] || Target;
  };

  const stats = {
    total: threats.length,
    byType: threats.reduce((acc, threat) => {
      acc[threat.indicator.type] = (acc[threat.indicator.type] || 0) + 1;
      return acc;
    }, {}),
    bySeverity: threats.reduce((acc, threat) => {
      acc[threat.severity] = (acc[threat.severity] || 0) + 1;
      return acc;
    }, {})
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Threat Intelligence</h1>
          <p className="text-muted-foreground">Monitor and manage threat intelligence feeds</p>
        </div>
        <div className="flex space-x-2">
          <Button onClick={() => testSIEMConnection()} variant="outline">
            <RefreshCw className="h-4 w-4 mr-2" />
            Test SIEM
          </Button>
          <Button onClick={() => addCustomThreat({})}>
            <Plus className="h-4 w-4 mr-2" />
            Add Threat
          </Button>
        </div>
      </div>

      {/* Status Overview */}
      <Card>
        <CardHeader>
          <CardTitle>Feed Status</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="flex items-center justify-between p-3 border rounded-lg">
              <span className="text-sm font-medium">Feed Status</span>
              <Badge variant={status.enabled ? "default" : "secondary"}>
                {status.enabled ? "Enabled" : "Disabled"}
              </Badge>
            </div>
            <div className="flex items-center justify-between p-3 border rounded-lg">
              <span className="text-sm font-medium">Active Feeds</span>
              <Badge variant="outline">{status.feeds_count || 0}</Badge>
            </div>
            <div className="flex items-center justify-between p-3 border rounded-lg">
              <span className="text-sm font-medium">Indicators</span>
              <Badge variant="outline">{status.indicators_count || 0}</Badge>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Statistics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Total Threats</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.total}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Critical</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-red-600">{stats.bySeverity.critical || 0}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">High</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-orange-600">{stats.bySeverity.high || 0}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">IP Addresses</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.byType.ip || 0}</div>
          </CardContent>
        </Card>
      </div>

      {/* Filters */}
      <Card>
        <CardHeader>
          <CardTitle>Filters</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap gap-4">
            <div className="flex-1 min-w-[200px]">
              <div className="relative">
                <Search className="absolute left-3 top-3 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search threats..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  className="pl-10"
                />
              </div>
            </div>
            <Select value={filterType} onValueChange={setFilterType}>
              <SelectTrigger className="w-[180px]">
                <SelectValue placeholder="Filter by type" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Types</SelectItem>
                <SelectItem value="ip">IP Address</SelectItem>
                <SelectItem value="domain">Domain</SelectItem>
                <SelectItem value="url">URL</SelectItem>
                <SelectItem value="hash">Hash</SelectItem>
                <SelectItem value="email">Email</SelectItem>
              </SelectContent>
            </Select>
            <Select value={filterSeverity} onValueChange={setFilterSeverity}>
              <SelectTrigger className="w-[180px]">
                <SelectValue placeholder="Filter by severity" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Severities</SelectItem>
                <SelectItem value="low">Low</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardContent>
      </Card>

      {/* Threats List */}
      <Card>
        <CardHeader>
          <CardTitle>Threat Indicators ({filteredThreats.length})</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex items-center justify-center py-8">
              <RefreshCw className="h-6 w-6 animate-spin" />
            </div>
          ) : (
            <div className="space-y-4">
              {filteredThreats.map((threat, index) => {
                const Icon = getTypeIcon(threat.indicator.type);
                return (
                  <div key={index} className="flex items-center justify-between p-4 border rounded-lg">
                    <div className="flex items-center space-x-4">
                      <Icon className="h-5 w-5 text-muted-foreground" />
                      <div>
                        <div className="flex items-center space-x-2">
                          <h3 className="font-medium">{threat.indicator.value}</h3>
                          <Badge variant="outline">{threat.indicator.type}</Badge>
                          <Badge className={getSeverityColor(threat.severity)}>
                            {threat.severity}
                          </Badge>
                        </div>
                        <p className="text-sm text-muted-foreground">{threat.description}</p>
                        <div className="flex items-center space-x-4 mt-1">
                          <span className="text-xs text-muted-foreground">
                            Source: {threat.source}
                          </span>
                          <span className="text-xs text-muted-foreground">
                            Added: {new Date(threat.created_at).toLocaleDateString()}
                          </span>
                          {threat.expires_at && (
                            <span className="text-xs text-muted-foreground">
                              Expires: {new Date(threat.expires_at).toLocaleDateString()}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center space-x-2">
                      <Button size="sm" variant="outline">
                        <Edit className="h-4 w-4" />
                      </Button>
                      <Button 
                        size="sm" 
                        variant="destructive"
                        onClick={() => removeThreat(threat.id)}
                      >
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                );
              })}
              {filteredThreats.length === 0 && !loading && (
                <div className="text-center py-8">
                  <Target className="h-12 w-12 text-muted-foreground mx-auto" />
                  <p className="text-muted-foreground mt-2">No threats found</p>
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Feed Configuration */}
      <Card>
        <CardHeader>
          <CardTitle>Feed Configuration</CardTitle>
        </CardHeader>
        <CardContent>
          <Tabs defaultValue="feeds" className="w-full">
            <TabsList>
              <TabsTrigger value="feeds">Active Feeds</TabsTrigger>
              <TabsTrigger value="settings">Settings</TabsTrigger>
            </TabsList>
            
            <TabsContent value="feeds" className="space-y-4">
              <div className="text-sm text-muted-foreground">
                Configure threat intelligence feeds from various sources
              </div>
              {/* Feed configuration UI would go here */}
            </TabsContent>
            
            <TabsContent value="settings" className="space-y-4">
              <div className="text-sm text-muted-foreground">
                Configure update intervals, caching, and other settings
              </div>
              {/* Settings UI would go here */}
            </TabsContent>
          </Tabs>
        </CardContent>
      </Card>
    </div>
  );
};

export default ThreatIntelDashboard;
