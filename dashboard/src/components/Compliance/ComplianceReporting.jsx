import React, { useState, useEffect } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../ui/card';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { Input } from '../ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../ui/select';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/tabs';
import { Textarea } from '../ui/textarea';
import { Label } from '../ui/label';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '../ui/dialog';
import { Progress } from '../ui/progress';
import { API_ENDPOINTS, apiCall } from '../../utils/api';
import { 
  Plus, 
  Download, 
  Calendar, 
  AlertTriangle, 
  Shield,
  Settings,
  Eye,
  FileText
} from 'lucide-react';

const ComplianceReporting = () => {
  const [reports, setReports] = useState([]);
  const [standards, setStandards] = useState([]);
  const [schedules, setSchedules] = useState([]);
  const [dashboard, setDashboard] = useState({});
  const [activeTab, setActiveTab] = useState('dashboard');
  const [loading, setLoading] = useState(true);
  const [showCreateReport, setShowCreateReport] = useState(false);
  const [showSchedule, setShowSchedule] = useState(false);
  const [newReport, setNewReport] = useState({
    standard: 'gdpr',
    type: 'monthly',
    title: '',
    description: ''
  });

  useEffect(() => {
    const initializeData = async () => {
      try {
        await Promise.allSettled([
          fetchDashboard(),
          fetchReports(),
          fetchStandards(),
          fetchSchedules()
        ]);
      } catch (error) {
        console.error('Error initializing compliance data:', error);
      } finally {
        setLoading(false);
      }
    };
    
    initializeData();
  }, []);

  const fetchDashboard = async () => {
    try {
      const data = await apiCall(API_ENDPOINTS.COMPLIANCE_DASHBOARD);
      setDashboard(data || {});
    } catch (error) {
      console.error('Failed to fetch compliance dashboard:', error);
      setDashboard({
        overall_compliance: 0,
        reports_generated: 0,
        active_schedules: 0,
        risk_level: 'low',
        compliance_by_standard: {},
        recent_findings: []
      });
    }
  };

  const fetchReports = async () => {
    try {
      const data = await apiCall(API_ENDPOINTS.COMPLIANCE_REPORTS);
      setReports(data || []);
    } catch (error) {
      console.error('Failed to fetch reports:', error);
      setReports([]);
    }
  };

  const fetchStandards = async () => {
    try {
      const data = await apiCall(API_ENDPOINTS.COMPLIANCE_STANDARDS);
      setStandards(data || []);
    } catch (error) {
      console.error('Failed to fetch standards:', error);
      setStandards([]);
    }
  };

  const fetchSchedules = async () => {
    try {
      const data = await apiCall(API_ENDPOINTS.COMPLIANCE_SCHEDULES);
      setSchedules(data || []);
    } catch (error) {
      console.error('Failed to fetch schedules:', error);
      setSchedules([]);
    }
  };

  const createReport = async () => {
    try {
      const response = await fetch('/api/compliance/reports', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(newReport),
      });

      if (response.ok) {
        setShowCreateReport(false);
        setNewReport({ standard: 'gdpr', type: 'monthly', title: '', description: '' });
        fetchReports();
      }
    } catch (error) {
      console.error('Failed to create report:', error);
    }
  };

  const createSchedule = async (scheduleData) => {
    try {
      const response = await fetch('/api/compliance/schedules', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(scheduleData),
      });

      if (response.ok) {
        setShowSchedule(false);
        fetchSchedules();
      }
    } catch (error) {
      console.error('Failed to create schedule:', error);
    }
  };

  const getStatusColor = (status) => {
    switch (status) {
      case 'completed': return 'default';
      case 'generating': return 'secondary';
      case 'failed': return 'destructive';
      case 'scheduled': return 'outline';
      default: return 'outline';
    }
  };

  const getRiskColor = (risk) => {
    switch (risk) {
      case 'low': return 'text-green-500';
      case 'medium': return 'text-yellow-500';
      case 'high': return 'text-red-500';
      case 'critical': return 'text-red-600';
      default: return 'text-gray-500';
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-32 w-32 border-b-2 border-primary"></div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Compliance Reporting</h1>
          <p className="text-muted-foreground">Automated compliance reporting and risk assessment</p>
        </div>
        <div className="flex items-center space-x-2">
          <Dialog open={showSchedule} onOpenChange={setShowSchedule}>
            <DialogTrigger asChild>
              <Button variant="outline">
                <Calendar className="h-4 w-4 mr-2" />
                Schedule Report
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Schedule Compliance Report</DialogTitle>
                <DialogDescription>Set up automated report generation</DialogDescription>
              </DialogHeader>
              <div className="space-y-4">
                <div>
                  <Label htmlFor="standard">Compliance Standard</Label>
                  <Select>
                    <SelectTrigger>
                      <SelectValue placeholder="Select standard" />
                    </SelectTrigger>
                    <SelectContent>
                      {standards.map((standard) => (
                        <SelectItem key={standard.id} value={standard.id}>
                          {standard.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Label htmlFor="frequency">Frequency</Label>
                  <Select>
                    <SelectTrigger>
                      <SelectValue placeholder="Select frequency" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="daily">Daily</SelectItem>
                      <SelectItem value="weekly">Weekly</SelectItem>
                      <SelectItem value="monthly">Monthly</SelectItem>
                      <SelectItem value="quarterly">Quarterly</SelectItem>
                      <SelectItem value="annual">Annual</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Button onClick={() => createSchedule({})}>
                  Create Schedule
                </Button>
              </div>
            </DialogContent>
          </Dialog>
          <Dialog open={showCreateReport} onOpenChange={setShowCreateReport}>
            <DialogTrigger asChild>
              <Button>
                <Plus className="h-4 w-4 mr-2" />
                Generate Report
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Generate Compliance Report</DialogTitle>
                <DialogDescription>Create a new compliance report</DialogDescription>
              </DialogHeader>
              <div className="space-y-4">
                <div>
                  <Label htmlFor="standard">Compliance Standard</Label>
                  <Select value={newReport.standard} onValueChange={(value) => setNewReport(prev => ({ ...prev, standard: value }))}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {standards.map((standard) => (
                        <SelectItem key={standard.id} value={standard.id}>
                          {standard.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Label htmlFor="type">Report Type</Label>
                  <Select value={newReport.type} onValueChange={(value) => setNewReport(prev => ({ ...prev, type: value }))}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="daily">Daily</SelectItem>
                      <SelectItem value="weekly">Weekly</SelectItem>
                      <SelectItem value="monthly">Monthly</SelectItem>
                      <SelectItem value="quarterly">Quarterly</SelectItem>
                      <SelectItem value="annual">Annual</SelectItem>
                      <SelectItem value="on_demand">On Demand</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Label htmlFor="title">Report Title</Label>
                  <Input
                    id="title"
                    placeholder="Enter report title"
                    value={newReport.title}
                    onChange={(e) => setNewReport(prev => ({ ...prev, title: e.target.value }))}
                  />
                </div>
                <div>
                  <Label htmlFor="description">Description</Label>
                  <Textarea
                    id="description"
                    placeholder="Describe the report scope"
                    value={newReport.description}
                    onChange={(e) => setNewReport(prev => ({ ...prev, description: e.target.value }))}
                  />
                </div>
                <Button onClick={createReport} disabled={!newReport.title}>
                  Generate Report
                </Button>
              </div>
            </DialogContent>
          </Dialog>
        </div>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <TabsList>
          <TabsTrigger value="dashboard">Dashboard</TabsTrigger>
          <TabsTrigger value="reports">Reports</TabsTrigger>
          <TabsTrigger value="standards">Standards</TabsTrigger>
          <TabsTrigger value="schedules">Schedules</TabsTrigger>
        </TabsList>

        <TabsContent value="dashboard" className="space-y-4">
          {/* Overview Cards */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Overall Compliance</p>
                    <p className="text-2xl font-bold">{dashboard.overall_compliance || 0}%</p>
                  </div>
                  <Shield className="h-8 w-8 text-green-500" />
                </div>
                <Progress value={dashboard.overall_compliance || 0} className="mt-2" />
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Reports Generated</p>
                    <p className="text-2xl font-bold">{dashboard.reports_generated || 0}</p>
                  </div>
                  <FileText className="h-8 w-8 text-blue-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Active Schedules</p>
                    <p className="text-2xl font-bold">{dashboard.active_schedules || 0}</p>
                  </div>
                  <Calendar className="h-8 w-8 text-purple-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Risk Level</p>
                    <p className={`text-2xl font-bold ${getRiskColor(dashboard.risk_level)}`}>
                      {(dashboard.risk_level || 'low').toUpperCase()}
                    </p>
                  </div>
                  <AlertTriangle className="h-8 w-8 text-yellow-500" />
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Compliance by Standard */}
          <Card>
            <CardHeader>
              <CardTitle>Compliance by Standard</CardTitle>
              <CardDescription>Current compliance scores for each standard</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {Object.entries(dashboard.compliance_by_standard || {}).map(([standard, score]) => (
                  <div key={standard} className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <Shield className="h-4 w-4" />
                      <span className="font-medium">{standard.toUpperCase()}</span>
                    </div>
                    <div className="flex items-center space-x-2">
                      <Progress value={score} className="w-32" />
                      <span className="text-sm font-medium">{score}%</span>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          {/* Recent Findings */}
          <Card>
            <CardHeader>
              <CardTitle>Recent Findings</CardTitle>
              <CardDescription>Latest compliance assessment findings</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {(dashboard.recent_findings || []).map((finding) => (
                  <div key={finding.id} className="flex items-center justify-between p-4 border rounded-lg">
                    <div>
                      <h4 className="font-medium">{finding.description}</h4>
                      <p className="text-sm text-muted-foreground">{finding.standard.toUpperCase()} - {finding.severity}</p>
                    </div>
                    <Badge variant={finding.severity === 'high' ? 'destructive' : 'secondary'}>
                      {finding.severity}
                    </Badge>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="reports" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {reports.map((report) => (
              <Card key={report.id} className="hover:shadow-md transition-shadow">
                <CardContent className="p-6">
                  <div className="flex items-start justify-between mb-4">
                    <div className="flex items-center space-x-2">
                      <Badge variant={getStatusColor(report.status)}>
                        {report.status}
                      </Badge>
                      <Badge variant="outline">{report.standard}</Badge>
                    </div>
                    <span className="text-sm text-muted-foreground">
                      {new Date(report.generated_at).toLocaleDateString()}
                    </span>
                  </div>
                  <h3 className="font-semibold mb-2">{report.title}</h3>
                  <p className="text-sm text-muted-foreground mb-4 line-clamp-2">
                    {report.description}
                  </p>
                  <div className="space-y-2 text-sm">
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Compliance Score:</span>
                      <span className="font-medium">{report.compliance_score || 0}%</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Type:</span>
                      <span>{report.type}</span>
                    </div>
                  </div>
                  <div className="flex items-center space-x-2 mt-4">
                    <Button variant="outline" size="sm" className="flex-1">
                      <Eye className="h-4 w-4 mr-1" />
                      View
                    </Button>
                    <Button variant="outline" size="sm" className="flex-1">
                      <Download className="h-4 w-4 mr-1" />
                      Download
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="standards" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {standards.map((standard) => (
              <Card key={standard.id} className="hover:shadow-md transition-shadow">
                <CardContent className="p-6">
                  <div className="flex items-center justify-between mb-4">
                    <h3 className="font-semibold">{standard.name}</h3>
                    <Badge variant="outline">{standard.category}</Badge>
                  </div>
                  <p className="text-sm text-muted-foreground mb-4">
                    {standard.description}
                  </p>
                  <div className="flex items-center justify-between">
                    <span className="text-sm text-muted-foreground">ID: {standard.id}</span>
                    <Button variant="outline" size="sm">
                      Configure
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="schedules" className="space-y-4">
          <div className="space-y-4">
            {schedules.map((schedule) => (
              <Card key={schedule.id}>
                <CardContent className="p-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <h3 className="font-semibold">{schedule.standard} - {schedule.type}</h3>
                      <p className="text-sm text-muted-foreground">
                        Frequency: {schedule.frequency} | Next run: {new Date(schedule.next_run).toLocaleDateString()}
                      </p>
                    </div>
                    <div className="flex items-center space-x-2">
                      <Badge variant={schedule.enabled ? 'default' : 'secondary'}>
                        {schedule.enabled ? 'Active' : 'Inactive'}
                      </Badge>
                      <Button variant="outline" size="sm">
                        <Settings className="h-4 w-4" />
                      </Button>
                    </div>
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

export default ComplianceReporting;
