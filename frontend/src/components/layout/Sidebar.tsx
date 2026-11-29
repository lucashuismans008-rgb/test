import React from "react";
import {
  Shield, LayoutDashboard, Globe, Network, Dna, Lock,
  Bug, Radar, FileSearch, Fish, Laptop, Wifi, FileText,
  AlertTriangle, FileCheck, Bot, Cpu, Settings, Sliders, ChevronLeft, ChevronRight,
  Search, Target, Zap, Clock, Server,
  ShieldAlert, Eye, Database, GitBranch, Layers, BarChart3, Code2
} from "lucide-react";

export type NavItem =
  | "overview"
  | "security-center"
  | "website-scanner"
  | "ip-intel"
  | "domain-intel"
  | "ssl-monitor"
  | "vulnerabilities"
  | "threat-intel"
  | "malware-analysis"
  | "phishing-detector"
  | "windows-protection"
  | "network-monitor"
  | "log-analyzer"
  | "incident-response"
  | "security-reports"
  | "ai-assistant"
  | "integrations"
  | "settings"
  | "administration"
  | "threat-hunting"
  | "attack-surface"
  | "soar"
  | "scheduler"
  | "server-monitoring"
  | "network-defense"
  | "zero-trust"
  | "threat-intel-center"
  | "attack-path"
  | "unified-incidents"
  | "risk-overview"
  | "developer-portal";

interface SidebarProps {
  currentTab: NavItem;
  onSelectTab: (tab: NavItem) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentTab,
  onSelectTab,
  collapsed,
  onToggleCollapse
}) => {
  const navSections = [
    {
      title: "Command & SOC",
      items: [
        { id: "overview", label: "Overview", icon: LayoutDashboard },
        { id: "security-center", label: "Security Center", icon: Shield },
        { id: "incident-response", label: "Incident Response", icon: AlertTriangle },
        { id: "ai-assistant", label: "AI Security Assistant", icon: Bot },
        { id: "security-reports", label: "Security Reports", icon: FileCheck },
      ]
    },
    {
      title: "Scanners & Assets",
      items: [
        { id: "website-scanner", label: "Website Scanner", icon: Globe },
        { id: "ip-intel", label: "IP Intelligence", icon: Network },
        { id: "domain-intel", label: "Domain Intelligence", icon: Dna },
        { id: "ssl-monitor", label: "SSL & Certificate Monitor", icon: Lock },
        { id: "vulnerabilities", label: "Vulnerability Management", icon: Bug },
      ]
    },
    {
      title: "Threat Detection",
      items: [
        { id: "threat-intel", label: "Threat Intelligence", icon: Radar },
        { id: "malware-analysis", label: "Malware Analysis", icon: FileSearch },
        { id: "phishing-detector", label: "Phishing Detector", icon: Fish },
        { id: "log-analyzer", label: "Log Analyzer", icon: FileText },
      ]
    },
    {
      title: "Endpoints & Network",
      items: [
        { id: "windows-protection", label: "Windows Protection", icon: Laptop },
        { id: "network-monitor", label: "Network Monitor", icon: Wifi },
        { id: "integrations", label: "Integrations", icon: Cpu },
      ]
    },
    {
      title: "Phase 3 — Advanced Intelligence",
      items: [
        { id: "threat-hunting", label: "Threat Hunting", icon: Search },
        { id: "attack-surface", label: "Attack Surface", icon: Target },
        { id: "soar", label: "Auto Response (SOAR)", icon: Zap },
        { id: "scheduler", label: "Background Scheduler", icon: Clock },
      ]
    },
    {
      title: "Phase 6 — Advanced Defense",
      items: [
        { id: "network-defense", label: "Network Defense (NIDS)", icon: ShieldAlert },
        { id: "zero-trust", label: "Zero Trust Engine", icon: Eye },
        { id: "threat-intel-center", label: "Threat Intel Center", icon: Database },
        { id: "attack-path", label: "Attack Path Analysis", icon: GitBranch },
        { id: "unified-incidents", label: "Unified Incidents", icon: Layers },
        { id: "risk-overview", label: "Risk Overview", icon: BarChart3 },
      ]
    },
    {
      title: "System & APIs",
      items: [
        { id: "developer-portal", label: "Developer Portal", icon: Code2 },
        { id: "server-monitoring", label: "Server Monitoring", icon: Server },
        { id: "settings", label: "Settings", icon: Settings },
        { id: "administration", label: "Administration", icon: Sliders },
      ]
    }
  ];

  return (
    <aside
      className={`bg-slate-950/95 backdrop-blur-xl border-r border-slate-800/80 transition-all duration-300 flex flex-col justify-between shrink-0 h-screen sticky top-0 shadow-2xl z-40 ${
        collapsed ? "w-18" : "w-64"
      }`}
    >
      <div>
        {/* Brand Header */}
        <div className="h-16 px-4 flex items-center justify-between border-b border-slate-800/80 bg-slate-950/60">
          {!collapsed && (
            <div className="flex items-center space-x-3">
              <div className="w-9 h-9 rounded-xl bg-gradient-to-tr from-purple-600 via-indigo-600 to-violet-500 flex items-center justify-center text-white shadow-lg shadow-purple-500/25 border border-purple-400/30">
                <span className="font-black text-xs tracking-tighter">CG</span>
              </div>
              <div>
                <span className="font-black text-sm tracking-widest bg-gradient-to-r from-white via-slate-100 to-purple-200 bg-clip-text text-transparent block">
                  CYBERGUARD
                </span>
                <span className="text-[9px] text-purple-400 font-mono tracking-wider block font-semibold">
                  TOTAL PROTECTION 3.0
                </span>
              </div>
            </div>
          )}
          {collapsed && (
            <div className="w-9 h-9 mx-auto rounded-xl bg-gradient-to-tr from-purple-600 via-indigo-600 to-violet-500 flex items-center justify-center text-white shadow-lg shadow-purple-500/20">
              <span className="font-black text-xs">CG</span>
            </div>
          )}
        </div>

        {/* Navigation Items */}
        <div className="p-3 space-y-5 overflow-y-auto max-h-[calc(100vh-8.5rem)]">
          {navSections.map((sec, idx) => (
            <div key={idx} className="space-y-1">
              {!collapsed && (
                <div className="text-[10px] font-bold text-slate-400/80 uppercase tracking-widest px-3 mb-1.5 flex items-center justify-between">
                  <span>{sec.title}</span>
                  <span className="w-1.5 h-1.5 rounded-full bg-purple-500/40"></span>
                </div>
              )}
              {sec.items.map((item) => {
                const Icon = item.icon;
                const isActive = currentTab === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => onSelectTab(item.id as NavItem)}
                    className={`w-full flex items-center space-x-3 px-3 py-2 rounded-xl text-xs font-medium transition-all group relative ${
                      isActive
                        ? "bg-gradient-to-r from-purple-600/20 via-indigo-600/15 to-purple-600/5 text-purple-200 border border-purple-500/40 shadow-sm shadow-purple-500/20"
                        : "text-slate-400 hover:text-slate-100 hover:bg-slate-900/70"
                    }`}
                    title={collapsed ? item.label : undefined}
                  >
                    {isActive && (
                      <span className="absolute left-0 top-1/2 -translate-y-1/2 w-1 h-5 rounded-r-full bg-purple-500 shadow-sm shadow-purple-400"></span>
                    )}
                    <Icon
                      className={`w-4 h-4 shrink-0 transition-transform group-hover:scale-110 ${
                        isActive ? "text-purple-400" : "text-slate-400 group-hover:text-purple-300"
                      }`}
                    />
                    {!collapsed && <span className="truncate">{item.label}</span>}
                  </button>
                );
              })}
            </div>
          ))}
        </div>
      </div>

      {/* Collapse Toggle */}
      <div className="p-3 border-t border-slate-800/80 bg-slate-950/40">
        <button
          onClick={onToggleCollapse}
          className="w-full flex items-center justify-center space-x-2 py-2 text-xs text-slate-400 hover:text-purple-300 hover:bg-purple-950/20 rounded-xl transition-all border border-transparent hover:border-purple-500/20"
        >
          {collapsed ? (
            <ChevronRight className="w-4 h-4" />
          ) : (
            <>
              <ChevronLeft className="w-4 h-4" />
              <span className="font-medium">Collapse Sidebar</span>
            </>
          )}
        </button>
      </div>
    </aside>
  );
};
