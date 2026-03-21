import React from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate, Link } from 'react-router-dom';
import { Sidebar, SidebarContent, SidebarHeader, SidebarMenu, SidebarMenuItem, SidebarMenuButton, SidebarProviderComponent } from './components/ui/sidebar';
import Header from './components/Header';
import Login from './components/Auth/Login';
import DashboardOverview from './components/Dashboard/Overview';
import ThreatIntelDashboard from './components/ThreatIntel/ThreatIntelDashboard';
import MLDashboard from './components/ML/MLDashboard';
import MobileDashboard from './components/Mobile/MobileDashboard';
import NetworkMonitor from './components/Network/NetworkMonitor';
import FileMonitor from './components/File/FileMonitor';
import BehavioralAnalytics from './components/Behavioral/BehavioralAnalytics';
import MITREAttack from './components/MITRE/MITREAttack';
import YARARules from './components/YARA/YARARules';
import SIEMIntegration from './components/SIEM/SIEMIntegration';
import ResponseEngine from './components/Response/ResponseEngine';
import MonitoringDashboard from './components/Monitoring/MonitoringDashboard';
import SettingsPage from './components/Settings/Settings';
// New components for enhanced features
import RealTimeAlerts from './components/Alerts/RealTimeAlerts';
import ForensicsInvestigation from './components/Forensics/ForensicsInvestigation';
import MultiTenantManagement from './components/Tenant/MultiTenantManagement';
import ComplianceReporting from './components/Compliance/ComplianceReporting';
import { AuthProvider, useAuth } from './hooks/useAuth';
import { 
  LayoutDashboard, 
  Shield, 
  Network, 
  FileText, 
  Brain, 
  Target, 
  Search, 
  Zap,
  Database,
  Cloud,
  Smartphone,
  Settings as SettingsIcon,
  Activity,
  BarChart3,
  Bell,
  Gavel,
  Users,
  FileCheck
} from 'lucide-react';

const AppContent = () => {
  const { user, login, logout, loading } = useAuth();

  const navigation = [
    {
      title: "Dashboard",
      icon: LayoutDashboard,
      href: "/dashboard",
      component: DashboardOverview
    },
    {
      title: "Network Monitor",
      icon: Network,
      href: "/network",
      component: NetworkMonitor
    },
    {
      title: "File Monitor",
      icon: FileText,
      href: "/files",
      component: FileMonitor
    },
    {
      title: "Behavioral Analytics",
      icon: Brain,
      href: "/behavior",
      component: BehavioralAnalytics
    },
    {
      title: "MITRE ATT&CK",
      icon: Target,
      href: "/mitre",
      component: MITREAttack
    },
    {
      title: "YARA Rules",
      icon: Search,
      href: "/yara",
      component: YARARules
    },
    {
      title: "Threat Intelligence",
      icon: Activity,
      href: "/threat-intel",
      component: ThreatIntelDashboard
    },
    {
      title: "ML Detection",
      icon: BarChart3,
      href: "/ml",
      component: MLDashboard
    },
    {
      title: "Response Engine",
      icon: Zap,
      href: "/response",
      component: ResponseEngine
    },
    {
      title: "SIEM Integration",
      icon: Database,
      href: "/siem",
      component: SIEMIntegration
    },
    {
      title: "Mobile Endpoints",
      icon: Smartphone,
      href: "/mobile",
      component: MobileDashboard
    },
    {
      title: "Monitoring",
      icon: Cloud,
      href: "/monitoring",
      component: MonitoringDashboard
    },
    {
      title: "Real-time Alerts",
      icon: Bell,
      href: "/alerts",
      component: RealTimeAlerts
    },
    {
      title: "Forensics",
      icon: Gavel,
      href: "/forensics",
      component: ForensicsInvestigation
    },
    {
      title: "Multi-tenant",
      icon: Users,
      href: "/tenant",
      component: MultiTenantManagement
    },
    {
      title: "Compliance",
      icon: FileCheck,
      href: "/compliance",
      component: ComplianceReporting
    },
    {
      title: "Settings",
      icon: SettingsIcon,
      href: "/settings",
      component: SettingsPage
    }
  ];

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-screen">
        <div className="animate-spin rounded-full h-32 w-32 border-b-2 border-primary"></div>
      </div>
    );
  }

  if (!user) {
    return <Login onLogin={login} />;
  }

  return (
    <Router future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <SidebarProviderComponent>
        <div className="flex h-screen bg-background">
          <Sidebar>
            <SidebarHeader className="border-b">
              <div className="flex items-center space-x-2 px-4 py-2">
                <Shield className="h-6 w-6" />
                <span className="font-bold text-lg">CyberHandsome</span>
              </div>
            </SidebarHeader>
            <SidebarContent>
              <SidebarMenu>
                {navigation.map((item) => (
                  <SidebarMenuItem key={item.href}>
                    <SidebarMenuButton asChild>
                      <Link to={item.href} className="flex items-center space-x-2">
                        <item.icon className="h-4 w-4" />
                        <span>{item.title}</span>
                      </Link>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                ))}
              </SidebarMenu>
            </SidebarContent>
          </Sidebar>
          
          <div className="flex-1 flex flex-col overflow-hidden">
            <Header user={user} onLogout={logout} />
            
            <main className="flex-1 overflow-auto p-6">
              <Routes>
                <Route path="/" element={<Navigate to="/dashboard" replace />} />
                {navigation.map((item) => (
                  <Route 
                    key={item.href}
                    path={item.href} 
                    element={<item.component />} 
                  />
                ))}
              </Routes>
            </main>
          </div>
        </div>
      </SidebarProviderComponent>
    </Router>
  );
};

export const App = () => (
  <AuthProvider>
    <AppContent />
  </AuthProvider>
);

export default App;
