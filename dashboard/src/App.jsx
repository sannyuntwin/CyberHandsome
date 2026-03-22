import React from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import LoginForm from './components/Auth/LoginForm';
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
import { AuthProvider, useAuth } from './contexts/AuthContext';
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
  FileCheck,
  TrendingUp,
  ShieldCheck,
  DollarSign,
  Globe,
  Briefcase,
  PieChart,
  Bot,
  Map,
  CreditCard,
  MonitorSpeaker,
  Building,
  Archive
} from 'lucide-react';

const AppContent = () => {
  const { user, logout, loading } = useAuth();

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
    // Enhanced Executive Dashboard Features
    {
      title: "Executive Dashboard",
      icon: TrendingUp,
      href: "/executive",
      component: () => <div>Executive Dashboard - Coming Soon</div>
    },
    {
      title: "AI Insights",
      icon: Bot,
      href: "/ai-insights",
      component: () => <div>AI Insights - Coming Soon</div>
    },
    {
      title: "Threat Map",
      icon: Map,
      href: "/threat-map",
      component: () => <div>Threat Map - Coming Soon</div>
    },
    {
      title: "Financial Metrics",
      icon: DollarSign,
      href: "/financial",
      component: () => <div>Financial Metrics - Coming Soon</div>
    },
    {
      title: "Zero Trust",
      icon: ShieldCheck,
      href: "/zero-trust",
      component: () => <div>Zero Trust - Coming Soon</div>
    },
    {
      title: "Cloud Security",
      icon: Globe,
      href: "/cloud-security",
      component: () => <div>Cloud Security - Coming Soon</div>
    },
    {
      title: "Mobile Security",
      icon: Smartphone,
      href: "/mobile-security",
      component: () => <div>Mobile Security - Coming Soon</div>
    },
    {
      title: "Business Intelligence",
      icon: Briefcase,
      href: "/business-intelligence",
      component: () => <div>Business Intelligence - Coming Soon</div>
    },
    {
      title: "Risk Management",
      icon: PieChart,
      href: "/risk-management",
      component: () => <div>Risk Management - Coming Soon</div>
    },
    {
      title: "API Marketplace",
      icon: CreditCard,
      href: "/api-marketplace",
      component: () => <div>API Marketplace - Coming Soon</div>
    },
    {
      title: "Executive Briefing",
      icon: MonitorSpeaker,
      href: "/executive-briefing",
      component: () => <div>Executive Briefing - Coming Soon</div>
    },
    {
      title: "ERP Integration",
      icon: Building,
      href: "/erp-integration",
      component: () => <div>ERP Integration - Coming Soon</div>
    },
    {
      title: "Archive Analysis",
      icon: Archive,
      href: "/archive-analysis",
      component: () => <div>Archive Analysis - Coming Soon</div>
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
          element={!user ? <LoginForm /> : <Navigate to="/dashboard" replace />} 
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
          {/* Enhanced Executive Dashboard Features */}
          <Route path="/executive" element={<div>Executive Dashboard - Coming Soon</div>} />
          <Route path="/ai-insights" element={<div>AI Insights - Coming Soon</div>} />
          <Route path="/threat-map" element={<div>Threat Map - Coming Soon</div>} />
          <Route path="/financial" element={<div>Financial Metrics - Coming Soon</div>} />
          <Route path="/zero-trust" element={<div>Zero Trust - Coming Soon</div>} />
          <Route path="/cloud-security" element={<div>Cloud Security - Coming Soon</div>} />
          <Route path="/mobile-security" element={<div>Mobile Security - Coming Soon</div>} />
          <Route path="/business-intelligence" element={<div>Business Intelligence - Coming Soon</div>} />
          <Route path="/risk-management" element={<div>Risk Management - Coming Soon</div>} />
          <Route path="/api-marketplace" element={<div>API Marketplace - Coming Soon</div>} />
          <Route path="/executive-briefing" element={<div>Executive Briefing - Coming Soon</div>} />
          <Route path="/erp-integration" element={<div>ERP Integration - Coming Soon</div>} />
          <Route path="/archive-analysis" element={<div>Archive Analysis - Coming Soon</div>} />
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
