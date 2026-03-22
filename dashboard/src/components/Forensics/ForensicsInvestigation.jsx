import React, { useState, useEffect } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../ui/card';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { Input } from '../ui/input';
import { Textarea } from '../ui/textarea';
import { Label } from '../ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../ui/select';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/tabs';
import { 
  Plus, 
  Download, 
  Eye, 
  Clock, 
  FileText,
  AlertTriangle,
  CheckCircle,
  Play,
  Pause,
  Upload
} from 'lucide-react';
import { API_ENDPOINTS, apiCall } from '../../utils/api';

const ForensicsInvestigation = () => {
  const [cases, setCases] = useState([]);
  const [evidence, setEvidence] = useState([]);
  const [activeTab, setActiveTab] = useState('cases');
  const [newCase, setNewCase] = useState({
    title: '',
    description: '',
    severity: 'medium',
    priority: 'normal'
  });

  useEffect(() => {
    fetchCases();
    fetchEvidence();
  }, []);

  const fetchCases = async () => {
    try {
      const data = await apiCall(API_ENDPOINTS.FORENSICS_INVESTIGATIONS);
      setCases(data.investigations || []);
    } catch (error) {
      console.error('Failed to fetch cases:', error);
      // Use sample data when API fails or forbidden
      setCases([
        {
          id: 'case-1',
          title: 'Ransomware Investigation',
          description: 'Corporate network ransomware incident',
          severity: 'critical',
          status: 'in_progress',
          created_at: '2024-03-20T10:00:00Z',
          evidence_count: 15,
          assigned_to: 'analyst-1'
        },
        {
          id: 'case-2',
          title: 'Data Breach Analysis',
          description: 'Suspicious data exactivity detected',
          severity: 'high',
          status: 'completed',
          created_at: '2024-03-18T14:30:00Z',
          evidence_count: 8,
          assigned_to: 'analyst-2'
        }
      ]);
    }
  };

  const fetchEvidence = async () => {
    try {
      const data = await apiCall(API_ENDPOINTS.FORENSICS_EVIDENCE);
      setEvidence(data.evidence || []);
    } catch (error) {
      console.error('Failed to fetch evidence:', error);
      // Use sample data when API fails or forbidden
      setEvidence([
        {
          id: 'evidence-1',
          case_id: 'case-1',
          filename: 'memory_dump_20240320.mem',
          type: 'memory',
          size: 2048576,
          hash: 'sha256:abc123...',
          collected_at: '2024-03-20T10:15:00Z',
          description: 'Memory dump from infected system'
        },
        {
          id: 'evidence-2',
          case_id: 'case-1',
          filename: 'suspicious_file.exe',
          type: 'file',
          size: 1024576,
          hash: 'sha256:def456...',
          collected_at: '2024-03-20T10:20:00Z',
          description: 'Suspicious executable found'
        }
      ]);
    }
  };

  const createCase = async () => {
    try {
      const response = await fetch('/api/forensics/investigations', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(newCase),
      });

      if (response.ok) {
        setNewCase({ title: '', description: '', severity: 'medium', priority: 'normal' });
        fetchCases();
      }
    } catch (error) {
      console.error('Failed to create case:', error);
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
      case 'completed': return <CheckCircle className="h-4 w-4 text-green-500" />;
      case 'in_progress': return <Play className="h-4 w-4 text-blue-500" />;
      case 'paused': return <Pause className="h-4 w-4 text-yellow-500" />;
      default: return <AlertTriangle className="h-4 w-4 text-red-500" />;
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Forensics & Investigation</h1>
          <p className="text-muted-foreground">Digital forensics case management and evidence analysis</p>
        </div>
        <div className="flex items-center space-x-2">
          <Button variant="outline">
            <Download className="h-4 w-4 mr-2" />
            Export Report
          </Button>
          <Button>
            <Plus className="h-4 w-4 mr-2" />
            New Case
          </Button>
        </div>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <TabsList>
          <TabsTrigger value="cases">Cases ({cases.length})</TabsTrigger>
          <TabsTrigger value="evidence">Evidence ({evidence.length})</TabsTrigger>
          <TabsTrigger value="timeline">Timeline</TabsTrigger>
          <TabsTrigger value="reports">Reports</TabsTrigger>
        </TabsList>

        <TabsContent value="cases" className="space-y-4">
          {/* New Case Form */}
          <Card>
            <CardHeader>
              <CardTitle>Create New Investigation Case</CardTitle>
              <CardDescription>Start a new digital forensics investigation</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <Label htmlFor="title">Case Title</Label>
                  <Input
                    id="title"
                    placeholder="Enter case title"
                    value={newCase.title}
                    onChange={(e) => setNewCase(prev => ({ ...prev, title: e.target.value }))}
                  />
                </div>
                <div>
                  <Label htmlFor="severity">Severity</Label>
                  <Select value={newCase.severity} onValueChange={(value) => setNewCase(prev => ({ ...prev, severity: value }))}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="low">Low</SelectItem>
                      <SelectItem value="medium">Medium</SelectItem>
                      <SelectItem value="high">High</SelectItem>
                      <SelectItem value="critical">Critical</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <div>
                <Label htmlFor="description">Description</Label>
                <Textarea
                  id="description"
                  placeholder="Describe the investigation details"
                  value={newCase.description}
                  onChange={(e) => setNewCase(prev => ({ ...prev, description: e.target.value }))}
                />
              </div>
              <Button onClick={createCase} disabled={!newCase.title || !newCase.description}>
                Create Case
              </Button>
            </CardContent>
          </Card>

          {/* Cases List */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {cases.map((case_) => (
              <Card key={case_.id} className="hover:shadow-md transition-shadow cursor-pointer">
                <CardContent className="p-6">
                  <div className="flex items-start justify-between mb-4">
                    <div className="flex items-center space-x-2">
                      {getStatusIcon(case_.status)}
                      <Badge variant={getSeverityColor(case_.severity)}>
                        {case_.severity}
                      </Badge>
                    </div>
                    <span className="text-sm text-muted-foreground">
                      {new Date(case_.created_at).toLocaleDateString()}
                    </span>
                  </div>
                  <h3 className="font-semibold mb-2">{case_.title}</h3>
                  <p className="text-sm text-muted-foreground mb-4 line-clamp-2">
                    {case_.description}
                  </p>
                  <div className="flex items-center justify-between">
                    <div className="text-sm text-muted-foreground">
                      {case_.evidence_count || 0} evidence items
                    </div>
                    <Button variant="outline" size="sm">
                      <Eye className="h-4 w-4 mr-1" />
                      View
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="evidence" className="space-y-4">
          {/* Evidence Upload */}
          <Card>
            <CardHeader>
              <CardTitle>Upload Evidence</CardTitle>
              <CardDescription>Add evidence to investigation cases</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="border-2 border-dashed border-gray-300 rounded-lg p-8 text-center">
                <Upload className="h-12 w-12 mx-auto mb-4 text-gray-400" />
                <p className="text-lg font-medium mb-2">Drop evidence files here</p>
                <p className="text-sm text-muted-foreground mb-4">
                  Support for logs, memory dumps, disk images, and network captures
                </p>
                <Button variant="outline">Select Files</Button>
              </div>
            </CardContent>
          </Card>

          {/* Evidence List */}
          <div className="space-y-4">
            {evidence.map((item) => (
              <Card key={item.id}>
                <CardContent className="p-6">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-4">
                      <FileText className="h-8 w-8 text-blue-500" />
                      <div>
                        <h3 className="font-semibold">{item.title}</h3>
                        <p className="text-sm text-muted-foreground">{item.description}</p>
                        <div className="flex items-center space-x-4 mt-2 text-sm text-muted-foreground">
                          <span>Type: {item.type}</span>
                          <span>Size: {item.size}</span>
                          <span>Collected: {new Date(item.collected_at).toLocaleString()}</span>
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center space-x-2">
                      <Button variant="outline" size="sm">
                        <Eye className="h-4 w-4 mr-1" />
                        Analyze
                      </Button>
                      <Button variant="outline" size="sm">
                        <Download className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="timeline" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Investigation Timeline</CardTitle>
              <CardDescription>Chronological view of investigation activities</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {/* Timeline events would be rendered here */}
                <div className="flex items-start space-x-4">
                  <div className="w-4 h-4 bg-blue-500 rounded-full mt-1"></div>
                  <div className="flex-1">
                    <div className="flex items-center space-x-2 mb-1">
                      <span className="font-medium">Case Created</span>
                      <span className="text-sm text-muted-foreground">2 hours ago</span>
                    </div>
                    <p className="text-sm text-muted-foreground">Investigation case "Suspicious Network Activity" was created</p>
                  </div>
                </div>
                <div className="flex items-start space-x-4">
                  <div className="w-4 h-4 bg-green-500 rounded-full mt-1"></div>
                  <div className="flex-1">
                    <div className="flex items-center space-x-2 mb-1">
                      <span className="font-medium">Evidence Added</span>
                      <span className="text-sm text-muted-foreground">1 hour ago</span>
                    </div>
                    <p className="text-sm text-muted-foreground">Network capture file uploaded to case</p>
                  </div>
                </div>
                <div className="flex items-start space-x-4">
                  <div className="w-4 h-4 bg-yellow-500 rounded-full mt-1"></div>
                  <div className="flex-1">
                    <div className="flex items-center space-x-2 mb-1">
                      <span className="font-medium">Analysis Started</span>
                      <span className="text-sm text-muted-foreground">30 minutes ago</span>
                    </div>
                    <p className="text-sm text-muted-foreground">Automated analysis of evidence files initiated</p>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="reports" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Investigation Reports</CardTitle>
              <CardDescription>Generate and view investigation reports</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <Button variant="outline" className="h-20 flex-col">
                  <FileText className="h-6 w-6 mb-2" />
                  <span>Generate Summary Report</span>
                </Button>
                <Button variant="outline" className="h-20 flex-col">
                  <Clock className="h-6 w-6 mb-2" />
                  <span>Generate Timeline Report</span>
                </Button>
                <Button variant="outline" className="h-20 flex-col">
                  <AlertTriangle className="h-6 w-6 mb-2" />
                  <span>Generate Threat Report</span>
                </Button>
                <Button variant="outline" className="h-20 flex-col">
                  <CheckCircle className="h-6 w-6 mb-2" />
                  <span>Generate Compliance Report</span>
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
};

export default ForensicsInvestigation;
