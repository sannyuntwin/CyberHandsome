import React from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import Login from './components/Auth/Login';
import Welcome from './components/Welcome/Welcome';
import AuthenticatedLayout from './components/Layout/AuthenticatedLayout';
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
import { ThemeProvider } from './components/Settings/ThemeContext';
import { 
  LayoutDashboard, 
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

  return (
    <Router future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <Routes>
        {/* Public Routes */}
        <Route path="/" element={<Welcome />} />
        <Route 
          path="/login" 
          element={!user ? <Login onLogin={login} /> : <Navigate to="/dashboard" replace />} 
        />
        
        {/* Protected Routes with Layout */}
        <Route element={user ? <AuthenticatedLayout user={user} logout={logout} navigation={navigation} /> : <Navigate to="/" replace />}>
          <Route path="/dashboard" element={<DashboardOverview />} />
          <Route path="/network" element={<NetworkMonitor />} />
          <Route path="/files" element={<FileMonitor />} />
          <Route path="/behavior" element={<BehavioralAnalytics />} />
          <Route path="/mitre" element={<MITREAttack />} />
          <Route path="/yara" element={<YARARules />} />
          <Route path="/threat-intel" element={<ThreatIntelDashboard />} />
          <Route path="/ml" element={<MLDashboard />} />
          <Route path="/response" element={<ResponseEngine />} />
          <Route path="/siem" element={<SIEMIntegration />} />
          <Route path="/mobile" element={<MobileDashboard />} />
          <Route path="/monitoring" element={<MonitoringDashboard />} />
          <Route path="/alerts" element={<RealTimeAlerts />} />
          <Route path="/forensics" element={<ForensicsInvestigation />} />
          <Route path="/tenant" element={<MultiTenantManagement />} />
          <Route path="/compliance" element={<ComplianceReporting />} />
          <Route path="/settings" element={<SettingsPage />} />
        </Route>
        
        {/* Fallback route */}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Router>
  );
};

const App = () => (
  <AuthProvider>
    <ThemeProvider>
      <AppContent />
    </ThemeProvider>
  </AuthProvider>
);

export default App;
