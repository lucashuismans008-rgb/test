import React, { useState } from "react";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { Header } from "./components/layout/Header";
import { Sidebar, NavItem } from "./components/layout/Sidebar";
import { LoginPage } from "./pages/LoginPage";

import { OverviewPage } from "./pages/OverviewPage";
import { SecurityCenterPage } from "./pages/SecurityCenterPage";
import { WebsiteScannerPage } from "./pages/WebsiteScannerPage";
import { IPIntelligencePage } from "./pages/IPIntelligencePage";
import { DomainIntelligencePage } from "./pages/DomainIntelligencePage";
import { SSLMonitorPage } from "./pages/SSLMonitorPage";
import { VulnerabilityPage } from "./pages/VulnerabilityPage";
import { ThreatIntelligencePage } from "./pages/ThreatIntelligencePage";
import { MalwareAnalysisPage } from "./pages/MalwareAnalysisPage";
import { PhishingDetectorPage } from "./pages/PhishingDetectorPage";
import { WindowsProtectionPage } from "./pages/WindowsProtectionPage";
import { NetworkMonitorPage } from "./pages/NetworkMonitorPage";
import { LogAnalyzerPage } from "./pages/LogAnalyzerPage";
import { IncidentResponsePage } from "./pages/IncidentResponsePage";
import { SecurityReportsPage } from "./pages/SecurityReportsPage";
import { AIAssistantPage } from "./pages/AIAssistantPage";
import { IntegrationsPage } from "./pages/IntegrationsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { AdministrationPage } from "./pages/AdministrationPage";
import { ThreatHuntingPage } from "./pages/ThreatHuntingPage";
import { AttackSurfacePage } from "./pages/AttackSurfacePage";
import { SoarPage } from "./pages/SoarPage";
import { SchedulerPage } from "./pages/SchedulerPage";
import { ServerMonitoringPage } from "./pages/ServerMonitoringPage";
// Phase 6
import { NetworkDefensePage } from "./pages/NetworkDefensePage";
import { ZeroTrustPage } from "./pages/ZeroTrustPage";
import { ThreatIntelCenterPage } from "./pages/ThreatIntelCenterPage";
import { AttackPathPage } from "./pages/AttackPathPage";
import { UnifiedIncidentsPage } from "./pages/UnifiedIncidentsPage";
import { RiskOverviewPage } from "./pages/RiskOverviewPage";
import { DeveloperPortalPage } from "./pages/DeveloperPortalPage";

const MainLayout: React.FC = () => {
  const { user, token, loading } = useAuth();
  const [currentTab, setCurrentTab] = useState<NavItem>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  if (loading) {
    return (
      <div className="min-h-screen bg-[#080d1a] flex items-center justify-center text-cyan-400 font-mono text-sm">
        <div className="flex items-center space-x-3">
          <div className="w-5 h-5 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin"></div>
          <span>INITIALIZING CYBERGUARD SOC...</span>
        </div>
      </div>
    );
  }

  if (!token || !user) {
    return <LoginPage />;
  }

  const renderContent = () => {
    switch (currentTab) {
      case "overview":
        return <OverviewPage onNavigate={(t) => setCurrentTab(t as NavItem)} />;
      case "security-center":
        return <SecurityCenterPage onNavigate={(t) => setCurrentTab(t as NavItem)} />;
      case "website-scanner":
        return <WebsiteScannerPage />;
      case "ip-intel":
        return <IPIntelligencePage />;
      case "domain-intel":
        return <DomainIntelligencePage />;
      case "ssl-monitor":
        return <SSLMonitorPage />;
      case "vulnerabilities":
        return <VulnerabilityPage />;
      case "threat-intel":
        return <ThreatIntelligencePage />;
      case "malware-analysis":
        return <MalwareAnalysisPage />;
      case "phishing-detector":
        return <PhishingDetectorPage />;
      case "windows-protection":
        return <WindowsProtectionPage />;
      case "network-monitor":
        return <NetworkMonitorPage />;
      case "log-analyzer":
        return <LogAnalyzerPage />;
      case "incident-response":
        return <IncidentResponsePage />;
      case "security-reports":
        return <SecurityReportsPage />;
      case "ai-assistant":
        return <AIAssistantPage />;
      case "integrations":
        return <IntegrationsPage />;
      case "settings":
        return <SettingsPage />;
      case "administration":
        return <AdministrationPage />;
      case "threat-hunting":
        return <ThreatHuntingPage />;
      case "attack-surface":
        return <AttackSurfacePage />;
      case "soar":
        return <SoarPage />;
      case "scheduler":
        return <SchedulerPage />;
      case "server-monitoring":
        return <ServerMonitoringPage />;
      case "network-defense":
        return <NetworkDefensePage />;
      case "zero-trust":
        return <ZeroTrustPage />;
      case "threat-intel-center":
        return <ThreatIntelCenterPage />;
      case "attack-path":
        return <AttackPathPage />;
      case "unified-incidents":
        return <UnifiedIncidentsPage />;
      case "risk-overview":
        return <RiskOverviewPage />;
      case "developer-portal":
        return <DeveloperPortalPage />;
      default:
        return <OverviewPage onNavigate={(t) => setCurrentTab(t as NavItem)} />;
    }
  };

  return (
    <div className="flex min-h-screen bg-[#080d1a] text-slate-100">
      <Sidebar
        currentTab={currentTab}
        onSelectTab={setCurrentTab}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed(!sidebarCollapsed)}
      />
      <div className="flex-1 flex flex-col min-w-0">
        <Header />
        <main className="flex-1 p-6 overflow-y-auto">
          {renderContent()}
        </main>
      </div>
    </div>
  );
};

export default function App() {
  return (
    <AuthProvider>
      <MainLayout />
    </AuthProvider>
  );
}
