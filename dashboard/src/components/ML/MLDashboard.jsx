import React, { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '../ui/card';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { Progress } from '../ui/progress';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/tabs';
import { 
  Brain, 
  Activity, 
  TrendingUp, 
  AlertTriangle,
  CheckCircle,
  Clock,
  BarChart3,
  Settings,
  Play,
  Pause,
  RefreshCw
} from 'lucide-react';

const MLDashboard = () => {
  const [mlStatus, setMlStatus] = useState({});
  const [predictions, setPredictions] = useState([]);
  const [trainingProgress, setTrainingProgress] = useState(0);
  const [isTraining, setIsTraining] = useState(false);

  useEffect(() => {
    fetchMLStatus();
    fetchPredictions();
    
    const interval = setInterval(() => {
      fetchMLStatus();
    }, 30000);

    return () => clearInterval(interval);
  }, []);

  const fetchMLStatus = async () => {
    try {
      const response = await fetch('/api/protected/ml/status');
      const data = await response.json();
      setMlStatus(data);
      setIsTraining(data.is_training || false);
    } catch (error) {
      console.error('Failed to fetch ML status:', error);
    }
  };

  const fetchPredictions = async () => {
    try {
      const response = await fetch('/api/protected/ml/predictions?limit=10');
      const data = await response.json();
      setPredictions(data.predictions || []);
    } catch (error) {
      console.error('Failed to fetch predictions:', error);
    }
  };

  const startTraining = async () => {
    try {
      const response = await fetch('/api/protected/ml/train', {
        method: 'POST'
      });
      
      if (response.ok) {
        setIsTraining(true);
        simulateTrainingProgress();
      }
    } catch (error) {
      console.error('Failed to start training:', error);
    }
  };

  const simulateTrainingProgress = () => {
    let progress = 0;
    const interval = setInterval(() => {
      progress += Math.random() * 10;
      if (progress >= 100) {
        progress = 100;
        clearInterval(interval);
        setIsTraining(false);
        fetchMLStatus();
      }
      setTrainingProgress(progress);
    }, 1000);
  };

  const getConfidenceColor = (confidence) => {
    if (confidence >= 0.8) return 'text-green-600';
    if (confidence >= 0.6) return 'text-yellow-600';
    return 'text-red-600';
  };

  const getStatusIcon = (status) => {
    switch (status) {
      case 'operational':
      case 'running':
        return <CheckCircle className="h-4 w-4 text-green-500" />;
      case 'training':
        return <Activity className="h-4 w-4 text-yellow-500" />;
      case 'error':
        return <AlertTriangle className="h-4 w-4 text-red-500" />;
      default:
        return <Clock className="h-4 w-4 text-gray-500" />;
    }
  };

  const getPredictionBadge = (prediction) => {
    const variants = {
      normal: 'default',
      anomaly: 'destructive',
      suspicious: 'secondary'
    };
    return <Badge variant={variants[prediction] || 'secondary'}>{prediction}</Badge>;
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Machine Learning Detection</h1>
          <p className="text-muted-foreground">Zero-day threat detection with AI</p>
        </div>
        <div className="flex space-x-2">
          <Button onClick={() => fetchMLStatus()} variant="outline">
            <RefreshCw className="h-4 w-4 mr-2" />
            Refresh
          </Button>
          <Button onClick={startTraining} disabled={isTraining}>
            {isTraining ? (
              <>
                <Activity className="h-4 w-4 mr-2 animate-pulse" />
                Training...
              </>
            ) : (
              <>
                <Play className="h-4 w-4 mr-2" />
                Train Model
              </>
            )}
          </Button>
        </div>
      </div>

      {/* Model Status */}
      <Card>
        <CardHeader>
          <CardTitle>Model Status</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Status</span>
                {getStatusIcon(mlStatus.is_running ? 'running' : 'stopped')}
              </div>
              <p className="text-xs text-muted-foreground">
                {mlStatus.is_running ? 'Operational' : 'Stopped'}
              </p>
            </div>
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Model Type</span>
                <Brain className="h-4 w-4 text-muted-foreground" />
              </div>
              <p className="text-xs text-muted-foreground">
                {mlStatus.model_type || 'Isolation Forest'}
              </p>
            </div>
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Training Status</span>
                {getStatusIcon(isTraining ? 'training' : 'idle')}
              </div>
              <p className="text-xs text-muted-foreground">
                {isTraining ? 'In Progress' : 'Ready'}
              </p>
            </div>
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Observations</span>
                <BarChart3 className="h-4 w-4 text-muted-foreground" />
              </div>
              <p className="text-xs text-muted-foreground">
                {mlStatus.observations_count || 0} samples
              </p>
            </div>
          </div>
          
          {isTraining && (
            <div className="mt-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Training Progress</span>
                <span className="text-sm text-muted-foreground">{Math.round(trainingProgress)}%</span>
              </div>
              <Progress value={trainingProgress} className="w-full" />
            </div>
          )}
        </CardContent>
      </Card>

      {/* Performance Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Accuracy</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-green-600">94.2%</div>
            <p className="text-xs text-muted-foreground">Last 100 predictions</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">False Positives</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-yellow-600">2.1%</div>
            <p className="text-xs text-muted-foreground">Below threshold</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Anomaly Rate</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-blue-600">0.8%</div>
            <p className="text-xs text-muted-foreground">Last 24 hours</p>
          </CardContent>
        </Card>
      </div>

      {/* Recent Predictions */}
      <Card>
        <CardHeader>
          <CardTitle>Recent Predictions</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-4">
            {predictions.length === 0 ? (
              <div className="text-center py-8">
                <Brain className="h-12 w-12 text-muted-foreground mx-auto" />
                <p className="text-muted-foreground mt-2">No predictions available</p>
              </div>
            ) : (
              predictions.map((prediction, index) => (
                <div key={index} className="flex items-center justify-between p-4 border rounded-lg">
                  <div className="flex items-center space-x-4">
                    <Brain className="h-5 w-5 text-muted-foreground" />
                    <div>
                      <div className="flex items-center space-x-2">
                        <h3 className="font-medium">{prediction.process_name}</h3>
                        {getPredictionBadge(prediction.prediction)}
                        <span className={`text-sm font-medium ${getConfidenceColor(prediction.confidence)}`}>
                          {Math.round(prediction.confidence * 100)}% confidence
                        </span>
                      </div>
                      <p className="text-sm text-muted-foreground">{prediction.explainable}</p>
                      <div className="flex items-center space-x-4 mt-1">
                        <span className="text-xs text-muted-foreground">
                          Device: {prediction.device_id}
                        </span>
                        <span className="text-xs text-muted-foreground">
                          Score: {prediction.anomaly_score.toFixed(3)}
                        </span>
                        <span className="text-xs text-muted-foreground">
                          {new Date(prediction.timestamp).toLocaleString()}
                        </span>
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center space-x-2">
                    <Button size="sm" variant="outline">
                      <Settings className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>
        </CardContent>
      </Card>

      {/* Feature Analysis */}
      <Card>
        <CardHeader>
          <CardTitle>Feature Analysis</CardTitle>
        </CardHeader>
        <CardContent>
          <Tabs defaultValue="importance" className="w-full">
            <TabsList>
              <TabsTrigger value="importance">Feature Importance</TabsTrigger>
              <TabsTrigger value="distribution">Feature Distribution</TabsTrigger>
              <TabsTrigger value="correlation">Feature Correlation</TabsTrigger>
            </TabsList>
            
            <TabsContent value="importance" className="space-y-4">
              <div className="space-y-4">
                {[
                  { name: 'CPU Usage', importance: 0.35 },
                  { name: 'Memory Usage', importance: 0.28 },
                  { name: 'Network Connections', importance: 0.18 },
                  { name: 'File Operations', importance: 0.12 },
                  { name: 'Command Length', importance: 0.07 }
                ].map((feature, index) => (
                  <div key={index} className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-medium">{feature.name}</span>
                      <span className="text-sm text-muted-foreground">
                        {(feature.importance * 100).toFixed(1)}%
                      </span>
                    </div>
                    <Progress value={feature.importance * 100} className="w-full" />
                  </div>
                ))}
              </div>
            </TabsContent>
            
            <TabsContent value="distribution" className="space-y-4">
              <div className="text-sm text-muted-foreground">
                Feature distribution analysis would be displayed here
              </div>
            </TabsContent>
            
            <TabsContent value="correlation" className="space-y-4">
              <div className="text-sm text-muted-foreground">
                Feature correlation matrix would be displayed here
              </div>
            </TabsContent>
          </Tabs>
        </CardContent>
      </Card>

      {/* Model Configuration */}
      <Card>
        <CardHeader>
          <CardTitle>Model Configuration</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="space-y-4">
              <h3 className="text-lg font-medium">Training Parameters</h3>
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-sm">Training Interval</span>
                  <Badge variant="outline">1 hour</Badge>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-sm">Feature Window</span>
                  <Badge variant="outline">10 samples</Badge>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-sm">Anomaly Threshold</span>
                  <Badge variant="outline">0.7</Badge>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-sm">Min Training Size</span>
                  <Badge variant="outline">100 samples</Badge>
                </div>
              </div>
            </div>
            <div className="space-y-4">
              <h3 className="text-lg font-medium">Model Information</h3>
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-sm">Algorithm</span>
                  <Badge variant="outline">Isolation Forest</Badge>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-sm">Version</span>
                  <Badge variant="outline">v2.0.0</Badge>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-sm">Last Training</span>
                  <Badge variant="outline">2 hours ago</Badge>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-sm">Model Size</span>
                  <Badge variant="outline">2.3 MB</Badge>
                </div>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
};

export default MLDashboard;
