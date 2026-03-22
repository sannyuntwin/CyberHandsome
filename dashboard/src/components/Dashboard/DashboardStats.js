import React from 'react';
import { Monitor, AlertTriangle, Activity, Terminal } from 'lucide-react';

const DashboardStats = ({ stats }) => {
  const statCards = [
    {
      title: 'Total Devices',
      value: stats.totalDevices,
      subtitle: `${stats.onlineDevices} online`,
      icon: Monitor,
      color: 'blue',
      trend: stats.onlineDevices > 0 ? 'up' : 'neutral'
    },
    {
      title: 'Security Alerts',
      value: stats.totalAlerts,
      subtitle: `${stats.criticalAlerts} critical, ${stats.highAlerts} high`,
      icon: AlertTriangle,
      color: stats.criticalAlerts > 0 ? 'red' : stats.highAlerts > 0 ? 'yellow' : 'green',
      trend: stats.totalAlerts > 0 ? 'up' : 'neutral'
    },
    {
      title: 'Online Devices',
      value: stats.onlineDevices,
      subtitle: `${stats.totalDevices > 0 ? Math.round((stats.onlineDevices / stats.totalDevices) * 100) : 0}% of total`,
      icon: Activity,
      color: stats.onlineDevices === stats.totalDevices ? 'green' : 'yellow',
      trend: 'neutral'
    },
    {
      title: 'Recent Activity',
      value: stats.recentLogs,
      subtitle: 'Last hour logs',
      icon: Terminal,
      color: 'purple',
      trend: stats.recentLogs > 10 ? 'up' : 'neutral'
    }
  ];

  const getColorClasses = (color) => {
    const colorMap = {
      blue: {
        bg: 'bg-blue-50',
        icon: 'text-blue-600',
        text: 'text-blue-900',
        border: 'border-blue-200'
      },
      green: {
        bg: 'bg-green-50',
        icon: 'text-green-600',
        text: 'text-green-900',
        border: 'border-green-200'
      },
      yellow: {
        bg: 'bg-yellow-50',
        icon: 'text-yellow-600',
        text: 'text-yellow-900',
        border: 'border-yellow-200'
      },
      red: {
        bg: 'bg-red-50',
        icon: 'text-red-600',
        text: 'text-red-900',
        border: 'border-red-200'
      },
      purple: {
        bg: 'bg-purple-50',
        icon: 'text-purple-600',
        text: 'text-purple-900',
        border: 'border-purple-200'
      }
    };
    return colorMap[color] || colorMap.blue;
  };

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
      {statCards.map((card, index) => {
        const Icon = card.icon;
        const colors = getColorClasses(card.color);
        
        return (
          <div key={index} className={`${colors.bg} rounded-lg border ${colors.border} p-6 slide-in`}>
            <div className="flex items-center justify-between">
              <div className="flex-1">
                <p className={`text-sm font-medium ${colors.text}`}>{card.title}</p>
                <p className={`text-2xl font-bold ${colors.text} mt-1`}>{card.value}</p>
                <p className={`text-xs ${colors.text} opacity-75 mt-1`}>{card.subtitle}</p>
              </div>
              <div className={`p-3 rounded-full ${colors.bg}`}>
                <Icon className={`h-6 w-6 ${colors.icon}`} />
              </div>
            </div>
            
            {/* Trend indicator */}
            {card.trend !== 'neutral' && (
              <div className="mt-4 flex items-center">
                <div className={`flex items-center text-xs ${colors.text}`}>
                  {card.trend === 'up' && (
                    <>
                      <svg className="h-3 w-3 mr-1" fill="currentColor" viewBox="0 0 20 20">
                        <path fillRule="evenodd" d="M5.293 9.707a1 1 0 010-1.414l4-4a1 1 0 011.414 0l4 4a1 1 0 01-1.414 1.414L11 7.414V15a1 1 0 11-2 0V7.414L6.707 9.707a1 1 0 01-1.414 0z" clipRule="evenodd" />
                      </svg>
                      <span>Increased</span>
                    </>
                  )}
                </div>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};

export default DashboardStats;
