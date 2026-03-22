import React, { useState, useEffect } from 'react';
import { Search, Filter, Download, Play, Clock, AlertTriangle, CheckCircle, XCircle, Database, Globe, Shield, Target, TrendingUp, Calendar, User, MapPin } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../ui/card';
import { Button } from '../ui/button';
import { Input } from '../ui/input';
import { Badge } from '../ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/tabs';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../ui/select';
import { Alert, AlertDescription } from '../ui/alert';

const ThreatHunting = () => {
  const [activeTab, setActiveTab] = useState('query');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedTimeRange, setSelectedTimeRange] = useState('24h');
  const [selectedSeverity, setSelectedSeverity] = useState('all');
  const [isLoading, setIsLoading] = useState(false);
  const [huntResults, setHuntResults] = useState([]);
  const [savedQueries, setSavedQueries] = useState([]);
  const [activeHunts, setActiveHunts] = useState([]);
  const [iocDatabase, setIocDatabase] = useState([]);

  // Sample data
  useEffect(() => {
    setSavedQueries([
      {
        id: 1,
        name: 'Suspicious PowerShell Activity',
        description: 'Detects suspicious PowerShell execution patterns',
        query: 'process.name:powershell AND (commandline:*download* OR commandline:*invoke-expression*)',
        category: 'Process',
        severity: 'High',
        lastRun: '2024-01-15T10:30:00Z',
        results: 15
      },
      {
        id: 2,
        name: 'Lateral Movement Detection',
        description: 'Identifies potential lateral movement attempts',
        query: 'network.destination_port:445 OR network.destination_port:3389 OR network.destination_port:22',
        category: 'Network',
        severity: 'Critical',
        lastRun: '2024-01-15T09:15:00Z',
        results: 3
      },
      {
        id: 3,
        name: 'Privilege Escalation',
        description: 'Detects privilege escalation attempts',
        query: 'process.name:sudo AND commandline:*su* OR process.name:runas',
        category: 'Process',
        severity: 'High',
        lastRun: '2024-01-15T08:45:00Z',
        results: 8
      }
    ]);

    setActiveHunts([
      {
        id: 1,
        name: 'Ransomware IOC Hunt',
        status: 'running',
        progress: 65,
        startTime: '2024-01-15T11:00:00Z',
        estimatedCompletion: '2024-01-15T11:30:00Z',
        scope: 'All Endpoints',
        results: 127
      },
      {
        id: 2,
        name: 'APT28 Campaign Analysis',
        status: 'completed',
        progress: 100,
        startTime: '2024-01-15T09:00:00Z',
        completionTime: '2024-01-15T10:15:00Z',
        scope: 'Critical Assets',
        results: 43
      }
    ]);

    setIocDatabase([
      {
        id: 1,
        type: 'ip',
        value: '192.168.1.100',
        description: 'Known C2 server',
        severity: 'Critical',
        source: 'VirusTotal',
        firstSeen: '2024-01-10T00:00:00Z',
        lastSeen: '2024-01-15T10:30:00Z',
        confidence: 95,
        tags: ['malware', 'c2', 'apt']
      },
      {
        id: 2,
        type: 'domain',
        value: 'malicious-domain.com',
        description: 'Phishing domain',
        severity: 'High',
        source: 'PhishTank',
        firstSeen: '2024-01-12T00:00:00Z',
        lastSeen: '2024-01-15T09:45:00Z',
        confidence: 88,
        tags: ['phishing', 'malware']
      },
      {
        id: 3,
        type: 'hash',
        value: 'a1b2c3d4e5f6...',
        description: 'Trojan downloader',
        severity: 'Critical',
        source: 'Hybrid Analysis',
        firstSeen: '2024-01-08T00:00:00Z',
        lastSeen: '2024-01-14T15:20:00Z',
        confidence: 92,
        tags: ['trojan', 'downloader']
      }
    ]);
  }, []);

  const handleRunHunt = async (queryId) => {
    setIsLoading(true);
    // Simulate API call
    setTimeout(() => {
      setIsLoading(false);
      setHuntResults([
        {
          id: 1,
          timestamp: '2024-01-15T10:30:00Z',
          endpoint: 'WIN-ABC123',
          user: 'john.doe',
          process: 'powershell.exe',
          commandline: 'powershell -c "Invoke-Expression ..."',
          severity: 'High',
          riskScore: 85,
          mitreTechnique: 'T1059.001',
          description: 'Suspicious PowerShell execution detected'
        },
        {
          id: 2,
          timestamp: '2024-01-15T10:25:00Z',
          endpoint: 'WIN-DEF456',
          user: 'jane.smith',
          process: 'cmd.exe',
          commandline: 'cmd /c net user administrator *',
          severity: 'Critical',
          riskScore: 92,
          mitreTechnique: 'T1098',
          description: 'Attempt to modify administrator password'
        }
      ]);
    }, 2000);
  };

  const handleExportResults = (format) => {
    // Implement export functionality
    console.log(`Exporting results in ${format} format`);
  };

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'Critical': return 'bg-red-100 text-red-800 border-red-200';
      case 'High': return 'bg-orange-100 text-orange-800 border-orange-200';
      case 'Medium': return 'bg-yellow-100 text-yellow-800 border-yellow-200';
      case 'Low': return 'bg-green-100 text-green-800 border-green-200';
      default: return 'bg-gray-100 text-gray-800 border-gray-200';
    }
  };

  const getStatusIcon = (status) => {
    switch (status) {
      case 'running': return <Clock className="w-4 h-4 text-blue-500" />;
      case 'completed': return <CheckCircle className="w-4 h-4 text-green-500" />;
      case 'failed': return <XCircle className="w-4 h-4 text-red-500" />;
      default: return <AlertTriangle className="w-4 h-4 text-yellow-500" />;
    }
  };

  return (
    <div className="p-6 space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold">Advanced Threat Hunting</h1>
          <p className="text-muted-foreground">Proactive threat detection and investigation</p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => handleExportResults('csv')}>
            <Download className="w-4 h-4 mr-2" />
            Export
          </Button>
          <Button>
            <Play className="w-4 h-4 mr-2" />
            New Hunt
          </Button>
        </div>
      </div>

      {/* Quick Stats */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Active Hunts</CardTitle>
            <Target className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{activeHunts.filter(h => h.status === 'running').length}</div>
            <p className="text-xs text-muted-foreground">Currently running</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">IOC Database</CardTitle>
            <Database className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{iocDatabase.length}</div>
            <p className="text-xs text-muted-foreground">Known indicators</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Detections Today</CardTitle>
            <AlertTriangle className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">47</div>
            <p className="text-xs text-muted-foreground">+12% from yesterday</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Risk Score</CardTitle>
            <TrendingUp className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">73.5</div>
            <p className="text-xs text-muted-foreground">Current risk level</p>
          </CardContent>
        </Card>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-4">
          <TabsTrigger value="query">Query Builder</TabsTrigger>
          <TabsTrigger value="saved">Saved Queries</TabsTrigger>
          <TabsTrigger value="active">Active Hunts</TabsTrigger>
          <TabsTrigger value="ioc">IOC Database</TabsTrigger>
        </TabsList>

        {/* Query Builder Tab */}
        <TabsContent value="query" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Threat Hunt Query Builder</CardTitle>
              <CardDescription>Build and execute advanced threat hunting queries</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-4">
                <div className="flex-1">
                  <Input
                    placeholder="Enter search query (e.g., process.name:powershell AND commandline:*download*)"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="font-mono"
                  />
                </div>
                <Select value={selectedTimeRange} onValueChange={setSelectedTimeRange}>
                  <SelectTrigger className="w-32">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="1h">Last Hour</SelectItem>
                    <SelectItem value="24h">Last 24h</SelectItem>
                    <SelectItem value="7d">Last 7 Days</SelectItem>
                    <SelectItem value="30d">Last 30 Days</SelectItem>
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
                <Button onClick={() => handleRunHunt()} disabled={isLoading}>
                  {isLoading ? (
                    <Clock className="w-4 h-4 mr-2 animate-spin" />
                  ) : (
                    <Search className="w-4 h-4 mr-2" />
                  )}
                  {isLoading ? 'Searching...' : 'Search'}
                </Button>
              </div>

              {/* Query Examples */}
              <div className="space-y-2">
                <h4 className="font-medium">Query Examples:</h4>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  <div className="p-2 bg-muted rounded text-sm font-mono cursor-pointer hover:bg-muted/80">
                    process.name:powershell AND commandline:*download*
                  </div>
                  <div className="p-2 bg-muted rounded text-sm font-mono cursor-pointer hover:bg-muted/80">
                    network.destination_port:445 AND user.name:*
                  </div>
                  <div className="p-2 bg-muted rounded text-sm font-mono cursor-pointer hover:bg-muted/80">
                    file.path:*%temp%* AND file.name:*.exe
                  </div>
                  <div className="p-2 bg-muted rounded text-sm font-mono cursor-pointer hover:bg-muted/80">
                    registry.path:*software\\microsoft\\windows\\currentversion\\run*
                  </div>
                </div>
              </div>

              {/* Results */}
              {huntResults.length > 0 && (
                <div className="space-y-2">
                  <h4 className="font-medium">Results ({huntResults.length}):</h4>
                  <div className="space-y-2">
                    {huntResults.map((result) => (
                      <div key={result.id} className="border rounded-lg p-4">
                        <div className="flex justify-between items-start mb-2">
                          <div className="flex items-center gap-2">
                            <Badge className={getSeverityColor(result.severity)}>
                              {result.severity}
                            </Badge>
                            <span className="text-sm text-muted-foreground">{result.timestamp}</span>
                          </div>
                          <div className="text-sm font-medium">Risk Score: {result.riskScore}</div>
                        </div>
                        <p className="font-medium mb-2">{result.description}</p>
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-sm">
                          <div>
                            <span className="font-medium">Endpoint:</span> {result.endpoint}
                          </div>
                          <div>
                            <span className="font-medium">User:</span> {result.user}
                          </div>
                          <div>
                            <span className="font-medium">Process:</span> {result.process}
                          </div>
                          <div>
                            <span className="font-medium">MITRE:</span> {result.mitreTechnique}
                          </div>
                        </div>
                        <div className="mt-2 p-2 bg-muted rounded text-sm font-mono">
                          {result.commandline}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Saved Queries Tab */}
        <TabsContent value="saved" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Saved Hunt Queries</CardTitle>
              <CardDescription>Pre-built and custom threat hunting queries</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {savedQueries.map((query) => (
                  <div key={query.id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-2">
                      <div>
                        <h3 className="font-medium">{query.name}</h3>
                        <p className="text-sm text-muted-foreground">{query.description}</p>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge className={getSeverityColor(query.severity)}>
                          {query.severity}
                        </Badge>
                        <Button size="sm" onClick={() => handleRunHunt(query.id)}>
                          <Play className="w-4 h-4 mr-1" />
                          Run
                        </Button>
                      </div>
                    </div>
                    <div className="space-y-2">
                      <div className="p-2 bg-muted rounded text-sm font-mono">
                        {query.query}
                      </div>
                      <div className="flex justify-between text-sm text-muted-foreground">
                        <span>Category: {query.category}</span>
                        <span>Last Run: {new Date(query.lastRun).toLocaleString()}</span>
                        <span>Results: {query.results}</span>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Active Hunts Tab */}
        <TabsContent value="active" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Active Threat Hunts</CardTitle>
              <CardDescription>Monitor running and completed threat hunting operations</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {activeHunts.map((hunt) => (
                  <div key={hunt.id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-2">
                      <div>
                        <h3 className="font-medium">{hunt.name}</h3>
                        <p className="text-sm text-muted-foreground">Scope: {hunt.scope}</p>
                      </div>
                      <div className="flex items-center gap-2">
                        {getStatusIcon(hunt.status)}
                        <Badge variant={hunt.status === 'running' ? 'default' : 'secondary'}>
                          {hunt.status}
                        </Badge>
                      </div>
                    </div>
                    
                    {hunt.status === 'running' && (
                      <div className="mb-4">
                        <div className="flex justify-between text-sm mb-1">
                          <span>Progress</span>
                          <span>{hunt.progress}%</span>
                        </div>
                        <div className="w-full bg-gray-200 rounded-full h-2">
                          <div 
                            className="bg-blue-600 h-2 rounded-full transition-all duration-300"
                            style={{ width: `${hunt.progress}%` }}
                          />
                        </div>
                      </div>
                    )}
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-sm">
                      <div>
                        <span className="font-medium">Start:</span> {new Date(hunt.startTime).toLocaleString()}
                      </div>
                      {hunt.completionTime && (
                        <div>
                          <span className="font-medium">Completed:</span> {new Date(hunt.completionTime).toLocaleString()}
                        </div>
                      )}
                      {hunt.estimatedCompletion && (
                        <div>
                          <span className="font-medium">Est. Completion:</span> {new Date(hunt.estimatedCompletion).toLocaleString()}
                        </div>
                      )}
                      <div>
                        <span className="font-medium">Results:</span> {hunt.results}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* IOC Database Tab */}
        <TabsContent value="ioc" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Indicator of Compromise (IOC) Database</CardTitle>
              <CardDescription>Known malicious indicators and threat intelligence</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {iocDatabase.map((ioc) => (
                  <div key={ioc.id} className="border rounded-lg p-4">
                    <div className="flex justify-between items-start mb-2">
                      <div className="flex items-center gap-2">
                        {ioc.type === 'ip' && <Globe className="w-4 h-4" />}
                        {ioc.type === 'domain' && <Globe className="w-4 h-4" />}
                        {ioc.type === 'hash' && <Shield className="w-4 h-4" />}
                        <div>
                          <h3 className="font-medium">{ioc.value}</h3>
                          <p className="text-sm text-muted-foreground">{ioc.description}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge className={getSeverityColor(ioc.severity)}>
                          {ioc.severity}
                        </Badge>
                        <Badge variant="outline">
                          {ioc.confidence}% Confidence
                        </Badge>
                      </div>
                    </div>
                    
                    <div className="flex flex-wrap gap-1 mb-2">
                      {ioc.tags.map((tag, index) => (
                        <Badge key={index} variant="secondary" className="text-xs">
                          {tag}
                        </Badge>
                      ))}
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-sm">
                      <div>
                        <span className="font-medium">Type:</span> {ioc.type.toUpperCase()}
                      </div>
                      <div>
                        <span className="font-medium">Source:</span> {ioc.source}
                      </div>
                      <div>
                        <span className="font-medium">First Seen:</span> {new Date(ioc.firstSeen).toLocaleDateString()}
                      </div>
                      <div>
                        <span className="font-medium">Last Seen:</span> {new Date(ioc.lastSeen).toLocaleDateString()}
                      </div>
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

export default ThreatHunting;
