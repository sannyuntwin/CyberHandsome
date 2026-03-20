import React from 'react';
import { AlertTriangle, AlertCircle, Info, Terminal, Clock } from 'lucide-react';

const AlertPanel = ({ alerts, compact = false }) => {
  const getSeverityColor = (severity) => {
    const colors = {
      critical: 'bg-red-50 border-red-200 text-red-900',
      high: 'bg-orange-50 border-orange-200 text-orange-900',
      medium: 'bg-yellow-50 border-yellow-200 text-yellow-900',
      low: 'bg-blue-50 border-blue-200 text-blue-900'
    };
    return colors[severity] || colors.low;
  };

  const getSeverityIcon = (severity) => {
    switch (severity) {
      case 'critical':
        return <AlertTriangle className="h-5 w-5 text-red-600" />;
      case 'high':
        return <AlertCircle className="h-5 w-5 text-orange-600" />;
      case 'medium':
        return <AlertCircle className="h-5 w-5 text-yellow-600" />;
      default:
        return <Info className="h-5 w-5 text-blue-600" />;
    }
  };

  const getSeverityBadge = (severity) => {
    const badges = {
      critical: 'bg-red-100 text-red-800',
      high: 'bg-orange-100 text-orange-800',
      medium: 'bg-yellow-100 text-yellow-800',
      low: 'bg-blue-100 text-blue-800'
    };
    return badges[severity] || badges.low;
  };

  const formatTime = (timestamp) => {
    const date = new Date(timestamp);
    return date.toLocaleString();
  };

  const formatRelativeTime = (timestamp) => {
    const date = new Date(timestamp);
    const now = new Date();
    const diffMs = now - date;
    const diffMins = Math.floor(diffMs / 60000);
    const diffHours = Math.floor(diffMins / 60);
    const diffDays = Math.floor(diffHours / 24);

    if (diffMins < 1) return 'Just now';
    if (diffMins < 60) return `${diffMins}m ago`;
    if (diffHours < 24) return `${diffHours}h ago`;
    return `${diffDays}d ago`;
  };

  if (alerts.length === 0) {
    return (
      <div className="p-8 text-center">
        <AlertTriangle className="h-12 w-12 text-gray-400 mx-auto mb-4" />
        <p className="text-gray-500">No security alerts</p>
        <p className="text-sm text-gray-400 mt-2">System is operating normally</p>
      </div>
    );
  }

  return (
    <div className={compact ? 'space-y-3' : 'space-y-4'}>
      {alerts.map((alert, index) => (
        <div
          key={alert.id || index}
          className={`border rounded-lg p-4 ${getSeverityColor(alert.severity)} slide-in`}
        >
          <div className="flex items-start justify-between">
            <div className="flex items-start space-x-3 flex-1">
              <div className="flex-shrink-0 mt-0.5">
                {getSeverityIcon(alert.severity)}
              </div>
              
              <div className="flex-1 min-w-0">
                <div className="flex items-center space-x-2 mb-1">
                  <h3 className="text-sm font-medium truncate">
                    {alert.rule_name}
                  </h3>
                  <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium ${getSeverityBadge(alert.severity)}`}>
                    {alert.severity.toUpperCase()}
                  </span>
                </div>
                
                <p className="text-sm mb-2">
                  {alert.description}
                </p>
                
                {/* Process Information */}
                {alert.process_info && (
                  <div className="bg-white bg-opacity-50 rounded p-2 mb-2">
                    <div className="flex items-center space-x-2 text-xs">
                      <Terminal className="h-3 w-3" />
                      <span className="font-medium">{alert.process_info.name}</span>
                      <span className="text-gray-600">PID: {alert.process_info.pid}</span>
                      {alert.process_info.cpu_percent > 0 && (
                        <span className="text-gray-600">CPU: {alert.process_info.cpu_percent.toFixed(1)}%</span>
                      )}
                    </div>
                    {alert.process_info.cmdline && (
                      <div className="mt-1 text-xs text-gray-600 truncate">
                        {alert.process_info.cmdline}
                      </div>
                    )}
                  </div>
                )}
                
                {/* Metadata */}
                <div className="flex items-center justify-between text-xs">
                  <div className="flex items-center space-x-4 text-gray-600">
                    <div className="flex items-center space-x-1">
                      <Clock className="h-3 w-3" />
                      <span title={formatTime(alert.timestamp)}>
                        {formatRelativeTime(alert.timestamp)}
                      </span>
                    </div>
                    <div>
                      Device: {alert.device_id}
                    </div>
                  </div>
                  
                  <div className="flex items-center space-x-2">
                    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium ${
                      alert.status === 'open' ? 'bg-red-100 text-red-800' :
                      alert.status === 'investigating' ? 'bg-yellow-100 text-yellow-800' :
                      'bg-green-100 text-green-800'
                    }`}>
                      {alert.status}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      ))}
    </div>
  );
};

export default AlertPanel;
