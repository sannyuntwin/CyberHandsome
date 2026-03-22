import React, { useState } from 'react';
import { Terminal, Clock, Monitor, ChevronDown, ChevronRight, Cpu, HardDrive } from 'lucide-react';

const LogViewer = ({ logs, compact = false }) => {
  const [expandedLogs, setExpandedLogs] = useState(new Set());

  const toggleLogExpansion = (logId) => {
    const newExpanded = new Set(expandedLogs);
    if (newExpanded.has(logId)) {
      newExpanded.delete(logId);
    } else {
      newExpanded.add(logId);
    }
    setExpandedLogs(newExpanded);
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

  const getLogTypeColor = (logType) => {
    switch (logType) {
      case 'new_process':
        return 'bg-success-500/10 border-success-500/20 text-foreground';
      case 'process_scan':
        return 'bg-primary/10 border-primary/20 text-foreground';
      default:
        return 'bg-muted/50 border-border text-foreground';
    }
  };

  const getLogTypeIcon = (logType) => {
    switch (logType) {
      case 'new_process':
        return <div className="w-2 h-2 bg-success-500 rounded-full"></div>;
      case 'process_scan':
        return <div className="w-2 h-2 bg-primary rounded-full"></div>;
      default:
        return <div className="w-2 h-2 bg-muted-foreground rounded-full"></div>;
    }
  };

  if (logs.length === 0) {
    return (
      <div className="p-8 text-center">
        <Terminal className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
        <p className="text-muted-foreground">No logs available</p>
        <p className="text-sm text-muted-foreground/70 mt-2">Logs will appear here when agents send data</p>
      </div>
    );
  }

  return (
    <div className={compact ? 'space-y-3' : 'space-y-4'}>
      {logs.map((log, index) => {
        const isExpanded = expandedLogs.has(log.id || index);
        const logId = log.id || index;

        return (
          <div
            key={logId}
            className={`border rounded-lg ${getLogTypeColor(log.log_type)} slide-in`}
          >
            <div className="p-4">
              {/* Log Header */}
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-3">
                  {getLogTypeIcon(log.log_type)}
                  <div>
                    <div className="flex items-center space-x-2">
                      <span className="font-medium text-sm">
                        {log.log_type === 'new_process' ? 'New Process Detected' : 'Process Scan'}
                      </span>
                      <span className="text-xs px-2 py-1 bg-background/50 rounded">
                        {log.processes?.length || 0} processes
                      </span>
                    </div>
                    <div className="flex items-center space-x-4 text-xs text-muted-foreground mt-1">
                      <div className="flex items-center space-x-1">
                        <Monitor className="h-3 w-3" />
                        <span>{log.device_id}</span>
                      </div>
                      <div className="flex items-center space-x-1">
                        <Clock className="h-3 w-3" />
                        <span title={formatTime(log.timestamp)}>
                          {formatRelativeTime(log.timestamp)}
                        </span>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Expand/Collapse Button */}
                {log.processes && log.processes.length > 0 && (
                  <button
                    onClick={() => toggleLogExpansion(logId)}
                    className="p-1 hover:bg-background/50 rounded transition-colors"
                  >
                    {isExpanded ? (
                      <ChevronDown className="h-4 w-4" />
                    ) : (
                      <ChevronRight className="h-4 w-4" />
                    )}
                  </button>
                )}
              </div>

              {/* Expanded Process Details */}
              {isExpanded && log.processes && (
                <div className="mt-4 space-y-2">
                  <div className="text-xs font-medium text-foreground mb-2">Process Details:</div>
                  {log.processes.slice(0, compact ? 3 : 10).map((process, procIndex) => (
                    <div key={procIndex} className="bg-background/50 rounded p-3">
                      <div className="flex items-center justify-between mb-1">
                        <div className="flex items-center space-x-2">
                          <Terminal className="h-3 w-3" />
                          <span className="font-medium text-sm">{process.name}</span>
                          <span className="text-xs text-muted-foreground">PID: {process.pid}</span>
                        </div>
                        <div className="flex items-center space-x-3 text-xs text-muted-foreground">
                          {process.cpu_percent > 0 && (
                            <div className="flex items-center space-x-1">
                              <Cpu className="h-3 w-3" />
                              <span>{process.cpu_percent.toFixed(1)}%</span>
                            </div>
                          )}
                          {process.memory_percent > 0 && (
                            <div className="flex items-center space-x-1">
                              <HardDrive className="h-3 w-3" />
                              <span>{process.memory_percent.toFixed(1)}%</span>
                            </div>
                          )}
                        </div>
                      </div>
                      
                      {process.executable && (
                        <div className="text-xs text-muted-foreground truncate mb-1">
                          Path: {process.executable}
                        </div>
                      )}
                      
                      {process.cmdline && (
                        <div className="text-xs text-muted-foreground font-mono bg-muted p-1 rounded truncate">
                          {process.cmdline}
                        </div>
                      )}
                    </div>
                  ))}
                  
                  {!compact && log.processes.length > 10 && (
                    <div className="text-xs text-muted-foreground text-center py-2">
                      ... and {log.processes.length - 10} more processes
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
};

export default LogViewer;
