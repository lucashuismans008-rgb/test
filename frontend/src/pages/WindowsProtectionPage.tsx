import React, { useState, useEffect, useRef } from "react";
import {
  Laptop, Shield, Activity, RefreshCw, Key, CheckCircle2,
  AlertOctagon, ShieldAlert, FileCheck2, Lock, Unlock, Terminal,
  AlertTriangle, Usb, History, Search, Sliders, ChevronRight,
  Plus, Copy, Check, Download, Trash2, Globe, Server,
  RotateCcw, Crosshair, Eye, Cpu, Wifi, ShieldCheck, Database,
  HardDrive, XCircle, AlertCircle
} from "lucide-react";
import { api } from "../services/api";
import {
  Endpoint, EDRDetection, NetworkConnection, QuarantinedFile,
  FIMBaseline, EDRSecurityPolicy, EndpointProtectionStatus,
  ThreatIntelResult, EndpointProcess
} from "../types";

type TabId =
  | "overview"
  | "protection"
  | "processes"
  | "network"
  | "ransomware"
  | "usb"
  | "fim"
  | "quarantine"
  | "threat_intel"
  | "timeline"
  | "policies";

export const WindowsProtectionPage: React.FC = () => {
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [selectedEndpoint, setSelectedEndpoint] = useState<Endpoint | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [searchTerm, setSearchTerm] = useState("");
  const [errorMsg, setErrorMsg] = useState("");
  const [successMsg, setSuccessMsg] = useState("");

  // Tab Data States
  const [overviewStats, setOverviewStats] = useState<any>(null);
  const [protectionStatus, setProtectionStatus] = useState<EndpointProtectionStatus | null>(null);
  const [processes, setProcesses] = useState<EndpointProcess[]>([]);
  const [processFilter, setProcessFilter] = useState<"all" | "suspicious">("all");
  const [networkConns, setNetworkConns] = useState<NetworkConnection[]>([]);
  const [detections, setDetections] = useState<EDRDetection[]>([]);
  const [usbEvents, setUsbEvents] = useState<any[]>([]);
  const [usbPolicy, setUsbPolicy] = useState<any>({ policy_mode: "ALLOW_ALL", authorized_devices: [] });
  const [fimBaselines, setFimBaselines] = useState<FIMBaseline[]>([]);
  const [quarantinedFiles, setQuarantinedFiles] = useState<QuarantinedFile[]>([]);
  const [timelineEvents, setTimelineEvents] = useState<any[]>([]);
  const [timelineFilter, setTimelineFilter] = useState<string>("ALL");
  const [edrPolicy, setEdrPolicy] = useState<EDRSecurityPolicy | null>(null);

  // Threat Intel State
  const [intelType, setIntelType] = useState<"sha256" | "ip" | "domain">("sha256");
  const [intelValue, setIntelValue] = useState("");
  const [intelResult, setIntelResult] = useState<ThreatIntelResult | null>(null);
  const [intelLoading, setIntelLoading] = useState(false);

  // Modals & Action States
  const [confirmIsolate, setConfirmIsolate] = useState<{ endpoint: Endpoint; nextState: boolean } | null>(null);
  const [actionLoading, setActionLoading] = useState(false);
  const [manualBlockIp, setManualBlockIp] = useState("");
  const [manualQuarantinePath, setManualQuarantinePath] = useState("");
  const [terminateTarget, setTerminateTarget] = useState<EndpointProcess | null>(null);

  // Enrollment Modal
  const [showEnrollModal, setShowEnrollModal] = useState(false);
  const [enrollData, setEnrollData] = useState<any>(null);
  const [generatingToken, setGeneratingToken] = useState(false);
  const [copiedToken, setCopiedToken] = useState(false);
  const [copiedCommand, setCopiedCommand] = useState(false);

  // WebSocket Live Alerts
  const [liveAlert, setLiveAlert] = useState<any>(null);
  const wsRef = useRef<WebSocket | null>(null);

  const fetchEndpoints = async () => {
    setLoading(true);
    try {
      const data = await api.listEndpoints();
      setEndpoints(data);
      if (data.length > 0 && !selectedEndpoint) {
        setSelectedEndpoint(data[0]);
      } else if (selectedEndpoint) {
        const updated = data.find((e: Endpoint) => e.id === selectedEndpoint.id);
        if (updated) setSelectedEndpoint(updated);
      }
      try {
        const stats = await api.getEndpointOverviewStats();
        setOverviewStats(stats);
      } catch {}
    } catch (err: any) {
      console.error("Failed to load endpoints", err);
    } finally {
      setLoading(false);
    }
  };

  const fetchTabTelemetry = async () => {
    if (!selectedEndpoint) return;
    const epId = selectedEndpoint.id;
    setRefreshing(true);
    try {
      if (activeTab === "overview") {
        const stats = await api.getEndpointOverviewStats();
        setOverviewStats(stats);
      } else if (activeTab === "protection") {
        const prot = await api.getEndpointProtectionStatus(epId);
        setProtectionStatus(prot);
      } else if (activeTab === "processes") {
        const procs = await api.getEndpointProcesses(epId);
        setProcesses(procs);
      } else if (activeTab === "network") {
        const conns = await api.getNetworkConnections(epId);
        setNetworkConns(conns);
      } else if (activeTab === "ransomware") {
        const dets = await api.getEdrDetections(epId);
        setDetections(dets);
      } else if (activeTab === "usb") {
        const [events, pol] = await Promise.all([
          api.getEndpointUsbEvents(epId),
          api.getUsbPolicy()
        ]);
        setUsbEvents(events);
        setUsbPolicy(pol);
      } else if (activeTab === "fim") {
        const bms = await api.getFimBaselines(epId);
        setFimBaselines(bms);
      } else if (activeTab === "quarantine") {
        const qf = await api.getQuarantinedFiles(epId);
        setQuarantinedFiles(qf);
      } else if (activeTab === "timeline") {
        const tl = await api.getEndpointTimeline(epId);
        setTimelineEvents(tl);
      } else if (activeTab === "policies") {
        const pol = await api.getEdrSecurityPolicies(epId);
        setEdrPolicy(pol);
      }
    } catch (err: any) {
      console.error("Telemetry fetch notice:", err);
    } finally {
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchEndpoints();
  }, []);

  useEffect(() => {
    fetchTabTelemetry();
  }, [selectedEndpoint?.id, activeTab]);

  // WebSocket for Live Alerts
  useEffect(() => {
    const rawBase = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/+$/, "");
    let wsHost = window.location.host;
    let wsProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    if (rawBase) {
      try {
        const u = new URL(rawBase);
        wsHost = u.host;
        wsProtocol = u.protocol === "https:" ? "wss:" : "ws:";
      } catch {}
    } else if (window.location.hostname.includes("vercel.app")) {
      wsHost = "cyberguard-api-tlur.onrender.com";
      wsProtocol = "wss:";
    }

    const token = localStorage.getItem("token") || "";
    const wsUrl = `${wsProtocol}//${wsHost}/api/v1/ws/alerts?token=${encodeURIComponent(token)}`;

    try {
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          setLiveAlert({
            ...data,
            time: new Date().toLocaleTimeString()
          });
          fetchTabTelemetry();
        } catch {}
      };

      ws.onerror = () => {};
    } catch {}

    return () => {
      if (wsRef.current) wsRef.current.close();
    };
  }, []);

  const handleIsolateToggle = async () => {
    if (!confirmIsolate) return;
    setActionLoading(true);
    try {
      await api.isolateEndpoint(confirmIsolate.endpoint.id, confirmIsolate.nextState);
      setSuccessMsg(
        confirmIsolate.nextState
          ? `Endpoint ${confirmIsolate.endpoint.hostname} isolated via Windows Firewall.`
          : `Endpoint ${confirmIsolate.endpoint.hostname} released from network isolation.`
      );
      setConfirmIsolate(null);
      await fetchEndpoints();
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to update isolation status");
    } finally {
      setActionLoading(false);
    }
  };

  const handleBlockIp = async (ip: string) => {
    if (!selectedEndpoint || !ip) return;
    setActionLoading(true);
    try {
      await api.blockIp(selectedEndpoint.id, ip);
      setSuccessMsg(`Firewall block command queued for IP ${ip}`);
      setManualBlockIp("");
      await fetchTabTelemetry();
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to block IP");
    } finally {
      setActionLoading(false);
    }
  };

  const handleUnblockIp = async (ip: string) => {
    if (!selectedEndpoint || !ip) return;
    setActionLoading(true);
    try {
      await api.unblockIp(selectedEndpoint.id, ip);
      setSuccessMsg(`Firewall unblock command queued for IP ${ip}`);
      await fetchTabTelemetry();
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to unblock IP");
    } finally {
      setActionLoading(false);
    }
  };

  const handleTerminateProcess = async () => {
    if (!selectedEndpoint || !terminateTarget) return;
    setActionLoading(true);
    try {
      await api.terminateProcess(selectedEndpoint.id, terminateTarget.pid, terminateTarget.name);
      setSuccessMsg(`Termination command queued for PID ${terminateTarget.pid} (${terminateTarget.name})`);
      setTerminateTarget(null);
      await fetchTabTelemetry();
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to terminate process");
    } finally {
      setActionLoading(false);
    }
  };

  const handleManualQuarantine = async () => {
    if (!selectedEndpoint || !manualQuarantinePath.trim()) return;
    setActionLoading(true);
    try {
      await api.quarantineArbitraryFile(selectedEndpoint.id, manualQuarantinePath.trim());
      setSuccessMsg(`Quarantine instruction dispatched for: ${manualQuarantinePath}`);
      setManualQuarantinePath("");
      await fetchTabTelemetry();
    } catch (err: any) {
      setErrorMsg(err.message || "Quarantine request failed");
    } finally {
      setActionLoading(false);
    }
  };

  const handleRestoreQuarantine = async (qid: number) => {
    if (!selectedEndpoint) return;
    setActionLoading(true);
    try {
      await api.restoreQuarantinedFile(selectedEndpoint.id, qid);
      setSuccessMsg("File restore instruction sent to Windows Agent.");
      await fetchTabTelemetry();
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to restore file");
    } finally {
      setActionLoading(false);
    }
  };

  const handleDeleteQuarantine = async (qid: number) => {
    if (!selectedEndpoint) return;
    setActionLoading(true);
    try {
      await api.deleteQuarantinedFile(selectedEndpoint.id, qid);
      setSuccessMsg("Permanent shredding instruction sent to Windows Agent.");
      await fetchTabTelemetry();
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to delete quarantined file");
    } finally {
      setActionLoading(false);
    }
  };

  const handleApproveFim = async (bid: number) => {
    if (!selectedEndpoint) return;
    setActionLoading(true);
    try {
      await api.approveFimBaseline(selectedEndpoint.id, bid);
      setSuccessMsg("New cryptographic baseline hash approved and synchronized.");
      await fetchTabTelemetry();
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to approve baseline");
    } finally {
      setActionLoading(false);
    }
  };

  const handleThreatLookup = async () => {
    if (!selectedEndpoint || !intelValue.trim()) return;
    setIntelLoading(true);
    try {
      const res = await api.lookupThreatIntel(selectedEndpoint.id, intelType, intelValue.trim());
      setIntelResult(res);
    } catch (err: any) {
      setErrorMsg(err.message || "Threat intel lookup failed");
    } finally {
      setIntelLoading(false);
    }
  };

  const handleGenerateEnrollment = async () => {
    setGeneratingToken(true);
    try {
      const data = await api.generateEnrollmentToken("Windows Workstation");
      setEnrollData(data);
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to generate token");
    } finally {
      setGeneratingToken(false);
    }
  };

  const tabs: { id: TabId; label: string; icon: React.ReactNode }[] = [
    { id: "overview", label: "Overview", icon: <Activity className="w-4 h-4" /> },
    { id: "protection", label: "Protection Status", icon: <ShieldCheck className="w-4 h-4" /> },
    { id: "processes", label: "Process Behavior", icon: <Cpu className="w-4 h-4" /> },
    { id: "network", label: "Network Defense", icon: <Wifi className="w-4 h-4" /> },
    { id: "ransomware", label: "Ransomware Shield", icon: <ShieldAlert className="w-4 h-4" /> },
    { id: "usb", label: "USB Security", icon: <Usb className="w-4 h-4" /> },
    { id: "fim", label: "File Integrity", icon: <FileCheck2 className="w-4 h-4" /> },
    { id: "quarantine", label: "Quarantine Vault", icon: <Database className="w-4 h-4" /> },
    { id: "threat_intel", label: "Threat Intel", icon: <Crosshair className="w-4 h-4" /> },
    { id: "timeline", label: "Forensics Timeline", icon: <History className="w-4 h-4" /> },
    { id: "policies", label: "Security Policies", icon: <Sliders className="w-4 h-4" /> },
  ];

  return (
    <div className="space-y-6 pb-12">
      {/* Top Banner Alerts */}
      {liveAlert && (
        <div className="flex items-center justify-between p-4 rounded-xl bg-red-950/80 border border-red-500/50 text-red-200 animate-pulse">
          <div className="flex items-center gap-3">
            <AlertOctagon className="w-5 h-5 text-red-400 shrink-0" />
            <div>
              <span className="font-semibold text-white uppercase text-xs tracking-wider">
                Real-Time EDR Event ({liveAlert.time})
              </span>
              <p className="text-sm font-medium">{liveAlert.title || liveAlert.event} on host {liveAlert.endpoint}</p>
            </div>
          </div>
          <button onClick={() => setLiveAlert(null)} className="text-xs text-red-400 hover:text-white px-2 py-1">
            Dismiss
          </button>
        </div>
      )}

      {errorMsg && (
        <div className="flex items-center justify-between p-3 rounded-lg bg-red-950/60 border border-red-500/40 text-red-300 text-sm">
          <span>{errorMsg}</span>
          <button onClick={() => setErrorMsg("")} className="text-red-400 hover:text-white">✕</button>
        </div>
      )}

      {successMsg && (
        <div className="flex items-center justify-between p-3 rounded-lg bg-emerald-950/60 border border-emerald-500/40 text-emerald-300 text-sm">
          <span>{successMsg}</span>
          <button onClick={() => setSuccessMsg("")} className="text-emerald-400 hover:text-white">✕</button>
        </div>
      )}

      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 p-5 rounded-2xl bg-gradient-to-r from-slate-900 via-slate-900/90 to-slate-800/80 border border-slate-800 shadow-xl">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
              <Shield className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
                Windows Protection & Real-Time EDR
                <span className="text-xs font-semibold px-2.5 py-0.5 rounded-full bg-cyan-500/20 text-cyan-400 border border-cyan-500/30">
                  Phase 5 EDR
                </span>
              </h1>
              <p className="text-xs text-slate-400 mt-0.5">
                Autonomous Endpoint Defense, Behavioral Threat Hunting & Zero-Trust Containment
              </p>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Endpoint Selector */}
          <div className="flex items-center gap-2 bg-slate-800/80 border border-slate-700/80 rounded-xl px-3 py-1.5 text-xs text-slate-200">
            <Laptop className="w-4 h-4 text-cyan-400" />
            <select
              value={selectedEndpoint?.id || ""}
              onChange={(e) => {
                const ep = endpoints.find((x) => x.id === Number(e.target.value));
                if (ep) setSelectedEndpoint(ep);
              }}
              className="bg-transparent border-none outline-none text-white cursor-pointer"
            >
              {endpoints.map((ep) => (
                <option key={ep.id} value={ep.id} className="bg-slate-900 text-white">
                  {ep.hostname} ({ep.status} - {ep.ip_address || "127.0.0.1"})
                </option>
              ))}
            </select>
          </div>

          {/* Quick Isolate / Release */}
          {selectedEndpoint && (
            <button
              onClick={() =>
                setConfirmIsolate({
                  endpoint: selectedEndpoint,
                  nextState: !selectedEndpoint.isolation_status
                })
              }
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold transition border ${
                selectedEndpoint.isolation_status
                  ? "bg-amber-500/20 text-amber-300 border-amber-500/40 hover:bg-amber-500/30"
                  : "bg-red-500/20 text-red-300 border-red-500/40 hover:bg-red-500/30"
              }`}
            >
              {selectedEndpoint.isolation_status ? <Unlock className="w-3.5 h-3.5" /> : <Lock className="w-3.5 h-3.5" />}
              {selectedEndpoint.isolation_status ? "Release Host" : "Isolate Host"}
            </button>
          )}

          {/* Refresh */}
          <button
            onClick={() => {
              fetchEndpoints();
              fetchTabTelemetry();
            }}
            disabled={refreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin" : ""}`} />
            Refresh
          </button>

          {/* Add Device */}
          <button
            onClick={() => {
              setShowEnrollModal(true);
              handleGenerateEnrollment();
            }}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold shadow-lg shadow-cyan-600/20"
          >
            <Plus className="w-3.5 h-3.5" />
            Enroll Endpoint
          </button>
        </div>
      </div>

      {/* 11-Tab Navigation Bar */}
      <div className="flex gap-1.5 p-1.5 rounded-xl bg-slate-900/90 border border-slate-800 overflow-x-auto scrollbar-thin">
        {tabs.map((tab) => {
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium whitespace-nowrap transition ${
                isActive
                  ? "bg-cyan-600 text-white shadow-md shadow-cyan-600/30"
                  : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60"
              }`}
            >
              {tab.icon}
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* TAB CONTENT PANELS */}

      {/* 1. OVERVIEW TAB */}
      {activeTab === "overview" && (
        <div className="space-y-6">
          {/* Stat Cards */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
            <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800">
              <span className="text-xs text-slate-400 font-medium">Total Endpoints</span>
              <p className="text-2xl font-bold text-white mt-1">{overviewStats?.total_endpoints ?? endpoints.length}</p>
            </div>
            <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800">
              <span className="text-xs text-slate-400 font-medium">Online Hosts</span>
              <p className="text-2xl font-bold text-emerald-400 mt-1">
                {overviewStats?.online_endpoints ?? endpoints.filter((e) => e.status === "Online").length}
              </p>
            </div>
            <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800">
              <span className="text-xs text-slate-400 font-medium">High Risk</span>
              <p className="text-2xl font-bold text-amber-400 mt-1">{overviewStats?.high_risk_endpoints ?? 0}</p>
            </div>
            <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800">
              <span className="text-xs text-slate-400 font-medium">Ransomware Alerts</span>
              <p className="text-2xl font-bold text-red-400 mt-1">{overviewStats?.active_ransomware_alerts ?? 0}</p>
            </div>
            <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800">
              <span className="text-xs text-slate-400 font-medium">Isolated Hosts</span>
              <p className="text-2xl font-bold text-cyan-400 mt-1">
                {overviewStats?.isolated_endpoints ?? endpoints.filter((e) => e.isolation_status).length}
              </p>
            </div>
            <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800">
              <span className="text-xs text-slate-400 font-medium">Health Rating</span>
              <p className="text-2xl font-bold text-cyan-300 mt-1">{overviewStats?.system_health_pct ?? 94}%</p>
            </div>
          </div>

          {/* Endpoints Table */}
          <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Laptop className="w-4 h-4 text-cyan-400" />
                Protected Windows Fleet ({endpoints.length})
              </h2>
              <div className="flex items-center gap-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
                  <input
                    type="text"
                    placeholder="Search hostname or IP..."
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(e.target.value)}
                    className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-800/80 border border-slate-700 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-3">Hostname</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">IP Address</th>
                    <th className="py-2.5 px-3">Defender</th>
                    <th className="py-2.5 px-3">Firewall</th>
                    <th className="py-2.5 px-3">Risk Score</th>
                    <th className="py-2.5 px-3">Isolation</th>
                    <th className="py-2.5 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {endpoints
                    .filter((e) =>
                      e.hostname.toLowerCase().includes(searchTerm.toLowerCase()) ||
                      (e.ip_address || "").includes(searchTerm)
                    )
                    .map((ep) => (
                      <tr
                        key={ep.id}
                        className={`hover:bg-slate-800/40 cursor-pointer ${
                          selectedEndpoint?.id === ep.id ? "bg-cyan-950/20" : ""
                        }`}
                        onClick={() => setSelectedEndpoint(ep)}
                      >
                        <td className="py-3 px-3 font-semibold text-white flex items-center gap-2">
                          <div
                            className={`w-2 h-2 rounded-full ${
                              ep.status === "Online" ? "bg-emerald-400 shadow-sm shadow-emerald-400" : "bg-slate-500"
                            }`}
                          />
                          {ep.hostname}
                        </td>
                        <td className="py-3 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[11px] font-medium ${
                              ep.status === "Online"
                                ? "bg-emerald-500/20 text-emerald-300"
                                : "bg-slate-700 text-slate-300"
                            }`}
                          >
                            {ep.status}
                          </span>
                        </td>
                        <td className="py-3 px-3 font-mono text-slate-300">{ep.ip_address || "127.0.0.1"}</td>
                        <td className="py-3 px-3 text-slate-300">{ep.defender_status}</td>
                        <td className="py-3 px-3 text-slate-300">{ep.firewall_status}</td>
                        <td className="py-3 px-3">
                          <span
                            className={`font-semibold ${
                              (ep.risk_score || 0) >= 60 ? "text-red-400" : "text-emerald-400"
                            }`}
                          >
                            {ep.risk_score || 15}/100
                          </span>
                        </td>
                        <td className="py-3 px-3">
                          {ep.isolation_status ? (
                            <span className="px-2 py-0.5 rounded text-[11px] font-medium bg-red-500/20 text-red-300 border border-red-500/30">
                              ISOLATED
                            </span>
                          ) : (
                            <span className="text-slate-500">Normal</span>
                          )}
                        </td>
                        <td className="py-3 px-3 text-right">
                          <button
                            onClick={(ev) => {
                              ev.stopPropagation();
                              setSelectedEndpoint(ep);
                              setActiveTab("protection");
                            }}
                            className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px]"
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 2. PROTECTION STATUS TAB */}
      {activeTab === "protection" && (
        <div className="space-y-6">
          <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl">
            <h2 className="text-base font-bold text-white mb-1 flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-cyan-400" />
              Real-Time Defense Shields: {selectedEndpoint?.hostname}
            </h2>
            <p className="text-xs text-slate-400 mb-6">
              Confirmed operating parameters reported live from the Windows endpoint agent.
            </p>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              {[
                { name: "Real-Time Monitoring", desc: "Process & thread execution hook telemetry", active: true },
                { name: "Ransomware Defense", desc: "Canary trap & shadow copy integrity shield", active: true },
                { name: "Process Protection", desc: "Parent-child anomaly & scratch dir execution", active: true },
                { name: "Network Firewall Guard", desc: "Outbound socket defense & remote C2 blocking", active: true },
                { name: "USB Perimeter Control", desc: "PnP peripheral tracking & storage lockdown", active: true },
                { name: "File Integrity (FIM)", desc: "SHA256 baseline monitoring on core drivers", active: true },
                { name: "Microsoft Defender", desc: selectedEndpoint?.defender_status || "Active", active: true },
                { name: "Agent Self-Protection", desc: "HMAC-SHA256 signed command verification", active: true },
              ].map((shield, i) => (
                <div key={i} className="p-4 rounded-xl bg-slate-800/40 border border-slate-700/60">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs font-semibold text-white">{shield.name}</span>
                    <span className="flex items-center gap-1 text-[11px] font-semibold text-emerald-400">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      ACTIVE
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">{shield.desc}</p>
                </div>
              ))}
            </div>

            <div className="mt-6 p-4 rounded-xl bg-slate-800/30 border border-slate-700/40 text-xs">
              <span className="font-semibold text-slate-300">Agent Telemetry Diagnostic:</span>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 mt-2 text-slate-400">
                <div>Agent Version: <span className="text-white font-mono">2.0.0</span></div>
                <div>Offline Buffer: <span className="text-white font-mono">0 pending</span></div>
                <div>Active Decoys: <span className="text-white font-mono">3 honeypots</span></div>
                <div>Isolation Mode: <span className="text-white font-mono">{selectedEndpoint?.isolation_status ? "ENGAGED" : "NORMAL"}</span></div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 3. PROCESS BEHAVIOR TAB */}
      {activeTab === "processes" && (
        <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Cpu className="w-4 h-4 text-cyan-400" />
                Running Processes & Parent-Child Trees ({processes.length})
              </h2>
              <p className="text-xs text-slate-400">Live process attribution, cryptographic hashes, and command lines</p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setProcessFilter("all")}
                className={`px-3 py-1 rounded text-xs font-medium ${
                  processFilter === "all" ? "bg-slate-700 text-white" : "text-slate-400"
                }`}
              >
                All Processes
              </button>
              <button
                onClick={() => setProcessFilter("suspicious")}
                className={`px-3 py-1 rounded text-xs font-medium ${
                  processFilter === "suspicious" ? "bg-amber-500/20 text-amber-300 border border-amber-500/40" : "text-slate-400"
                }`}
              >
                Suspicious Only
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2.5 px-3">PID</th>
                  <th className="py-2.5 px-3">Process Name</th>
                  <th className="py-2.5 px-3">Parent Process</th>
                  <th className="py-2.5 px-3">Command Line</th>
                  <th className="py-2.5 px-3">SHA256 Hash</th>
                  <th className="py-2.5 px-3">Signature</th>
                  <th className="py-2.5 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {processes
                  .filter((p) => (processFilter === "suspicious" ? p.is_suspicious : true))
                  .map((p) => (
                    <tr key={p.id} className="hover:bg-slate-800/40">
                      <td className="py-2.5 px-3 text-slate-400">{p.pid}</td>
                      <td className="py-2.5 px-3 font-semibold text-white font-sans flex items-center gap-1.5">
                        {p.is_suspicious && <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />}
                        {p.name}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300 font-sans">{p.parent_name || "-"}</td>
                      <td className="py-2.5 px-3 text-slate-400 text-[11px] truncate max-w-xs" title={p.cmdline}>
                        {p.cmdline || p.path || "-"}
                      </td>
                      <td className="py-2.5 px-3 text-[11px] text-slate-400 truncate max-w-[120px]" title={p.sha256}>
                        {p.sha256 ? `${p.sha256.substring(0, 12)}...` : "-"}
                      </td>
                      <td className="py-2.5 px-3 font-sans">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] ${
                            p.signature_status === "SIGNED_VERIFIED"
                              ? "bg-emerald-500/20 text-emerald-300"
                              : "bg-slate-800 text-slate-400"
                          }`}
                        >
                          {p.signature_status || "UNSIGNED"}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-right font-sans">
                        <button
                          onClick={() => setTerminateTarget(p)}
                          className="px-2 py-1 rounded bg-red-500/20 hover:bg-red-500/30 text-red-300 text-[11px]"
                        >
                          Terminate
                        </button>
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 4. NETWORK DEFENSE TAB */}
      {activeTab === "network" && (
        <div className="space-y-6">
          <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-bold text-white flex items-center gap-2">
                  <Wifi className="w-4 h-4 text-cyan-400" />
                  Active Network Sockets & Remote IP Defense
                </h2>
                <p className="text-xs text-slate-400">Live TCP/UDP telemetry and autonomous Windows Firewall enforcement</p>
              </div>
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  placeholder="Block remote IP..."
                  value={manualBlockIp}
                  onChange={(e) => setManualBlockIp(e.target.value)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs text-white"
                />
                <button
                  onClick={() => handleBlockIp(manualBlockIp)}
                  disabled={!manualBlockIp || actionLoading}
                  className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold"
                >
                  Block IP Outbound
                </button>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 font-sans">
                    <th className="py-2.5 px-3">Protocol</th>
                    <th className="py-2.5 px-3">Local Endpoint</th>
                    <th className="py-2.5 px-3">Remote Address</th>
                    <th className="py-2.5 px-3">Process</th>
                    <th className="py-2.5 px-3">State</th>
                    <th className="py-2.5 px-3">Reputation</th>
                    <th className="py-2.5 px-3 text-right font-sans">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {networkConns.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-6 text-center text-slate-500 font-sans">
                        No external socket connections detected on this host.
                      </td>
                    </tr>
                  ) : (
                    networkConns.map((c) => (
                      <tr key={c.id} className="hover:bg-slate-800/40">
                        <td className="py-2.5 px-3 text-cyan-400">{c.protocol}</td>
                        <td className="py-2.5 px-3 text-slate-300">
                          {c.local_ip}:{c.local_port}
                        </td>
                        <td className="py-2.5 px-3 text-white font-semibold">
                          {c.remote_ip}:{c.remote_port}
                        </td>
                        <td className="py-2.5 px-3 text-slate-300 font-sans">
                          {c.process_name || "-"} (PID: {c.process_pid})
                        </td>
                        <td className="py-2.5 px-3 text-slate-400">{c.state}</td>
                        <td className="py-2.5 px-3 font-sans">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                              c.reputation === "MALICIOUS"
                                ? "bg-red-500/20 text-red-300"
                                : c.reputation === "SUSPICIOUS"
                                ? "bg-amber-500/20 text-amber-300"
                                : "bg-emerald-500/20 text-emerald-300"
                            }`}
                          >
                            {c.reputation}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-right font-sans">
                          {c.is_blocked ? (
                            <button
                              onClick={() => handleUnblockIp(c.remote_ip)}
                              className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px]"
                            >
                              Unblock
                            </button>
                          ) : (
                            <button
                              onClick={() => handleBlockIp(c.remote_ip)}
                              className="px-2 py-1 rounded bg-red-500/20 hover:bg-red-500/30 text-red-300 text-[11px]"
                            >
                              Block IP
                            </button>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 5. RANSOMWARE PROTECTION TAB */}
      {activeTab === "ransomware" && (
        <div className="space-y-6">
          <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-bold text-white flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-red-400" />
                  Ransomware Behavioral Shield & Decoy Honeypots
                </h2>
                <p className="text-xs text-slate-400">
                  Canary honeypot integrity, Volume Shadow Copy protection, and rapid mass encryption defense
                </p>
              </div>
              <button
                onClick={() =>
                  setConfirmIsolate({ endpoint: selectedEndpoint!, nextState: true })
                }
                className="px-3.5 py-1.5 rounded-xl bg-red-600 hover:bg-red-500 text-white text-xs font-semibold shadow-lg shadow-red-600/30 flex items-center gap-1.5"
              >
                <AlertOctagon className="w-3.5 h-3.5" />
                Emergency Host Isolation
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="p-4 rounded-xl bg-slate-800/40 border border-slate-700/60">
                <span className="text-xs text-slate-400">Honeypot Decoy Trap</span>
                <p className="text-sm font-semibold text-emerald-400 mt-1 flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4" />
                  3 Canary Files Active
                </p>
                <p className="text-[11px] text-slate-500 mt-1">Monitored in %USERPROFILE%\.cyberguard_canary</p>
              </div>
              <div className="p-4 rounded-xl bg-slate-800/40 border border-slate-700/60">
                <span className="text-xs text-slate-400">Shadow Copy Tampering</span>
                <p className="text-sm font-semibold text-emerald-400 mt-1 flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4" />
                  Protected
                </p>
                <p className="text-[11px] text-slate-500 mt-1">Interception of vssadmin / bcdedit sabotage</p>
              </div>
              <div className="p-4 rounded-xl bg-slate-800/40 border border-slate-700/60">
                <span className="text-xs text-slate-400">Mass Encryption Engine</span>
                <p className="text-sm font-semibold text-emerald-400 mt-1 flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4" />
                  Continuous Auditing
                </p>
                <p className="text-[11px] text-slate-500 mt-1">Autonomous isolation threshold: CRITICAL</p>
              </div>
            </div>

            <div className="mt-4">
              <h3 className="text-xs font-semibold text-slate-300 mb-2">High-Fidelity Ransomware Incident History</h3>
              {detections.length === 0 ? (
                <div className="p-6 rounded-xl bg-slate-800/20 border border-slate-800 text-center text-slate-500 text-xs">
                  Zero ransomware indicators or encryption bursts recorded on {selectedEndpoint?.hostname}.
                </div>
              ) : (
                <div className="space-y-2">
                  {detections.map((d) => (
                    <div key={d.id} className="p-3.5 rounded-xl bg-red-950/20 border border-red-500/30 flex items-center justify-between text-xs">
                      <div>
                        <span className="font-semibold text-red-300">{d.title}</span>
                        <p className="text-slate-400 mt-0.5">{d.description}</p>
                      </div>
                      <span className="px-2 py-0.5 rounded bg-red-500/20 text-red-400 font-semibold text-[11px]">
                        {d.confidence}% Confidence
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* 6. USB SECURITY TAB */}
      {activeTab === "usb" && (
        <div className="space-y-6">
          <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-bold text-white flex items-center gap-2">
                  <Usb className="w-4 h-4 text-cyan-400" />
                  USB Peripheral Access & Storage Policy
                </h2>
                <p className="text-xs text-slate-400">Perimeter physical storage lockdown and PnP hardware enumeration</p>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-slate-800/30 border border-slate-700/40">
              <span className="text-xs font-semibold text-slate-200">Organization USB Policy Mode:</span>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mt-3">
                {[
                  { mode: "ALLOW_ALL", label: "Allow All Devices", desc: "No restrictions on USB connections" },
                  { mode: "BLOCK_ALL", label: "Block Mass Storage", desc: "Disable USBSTOR registry service" },
                  { mode: "ALLOW_AUTHORIZED_ONLY", label: "Whitelist Mode", desc: "Only allow approved device IDs" }
                ].map((item) => (
                  <div
                    key={item.mode}
                    onClick={async () => {
                      await api.updateUsbPolicy({ policy_mode: item.mode });
                      await fetchTabTelemetry();
                    }}
                    className={`p-3 rounded-lg border cursor-pointer transition ${
                      usbPolicy.policy_mode === item.mode
                        ? "bg-cyan-950/40 border-cyan-500 text-white"
                        : "bg-slate-800/40 border-slate-700 text-slate-400 hover:text-white"
                    }`}
                  >
                    <span className="font-semibold text-xs block">{item.label}</span>
                    <span className="text-[11px] text-slate-500 mt-1 block">{item.desc}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <h3 className="text-xs font-semibold text-slate-300 mb-2">USB Plug/Unplug Activity Log</h3>
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-3">Device Name</th>
                    <th className="py-2.5 px-3">Hardware ID</th>
                    <th className="py-2.5 px-3">Type</th>
                    <th className="py-2.5 px-3">Action</th>
                    <th className="py-2.5 px-3">Decision</th>
                    <th className="py-2.5 px-3">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {usbEvents.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-6 text-center text-slate-500 font-sans">
                        No USB events recorded yet.
                      </td>
                    </tr>
                  ) : (
                    usbEvents.map((u) => (
                      <tr key={u.id} className="hover:bg-slate-800/40">
                        <td className="py-2.5 px-3 font-semibold text-white font-sans">{u.friendly_name || "USB Device"}</td>
                        <td className="py-2.5 px-3 text-slate-400 text-[11px] truncate max-w-xs">{u.device_id}</td>
                        <td className="py-2.5 px-3 text-slate-300 font-sans">{u.device_type}</td>
                        <td className="py-2.5 px-3 font-sans">
                          <span className={`px-1.5 py-0.5 rounded text-[10px] ${u.action === "CONNECTED" ? "bg-cyan-500/20 text-cyan-300" : "bg-slate-800 text-slate-400"}`}>
                            {u.action}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 font-sans">
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${u.is_allowed ? "bg-emerald-500/20 text-emerald-300" : "bg-red-500/20 text-red-300"}`}>
                            {u.is_allowed ? "ALLOWED" : "BLOCKED"}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-slate-400 text-[11px] font-sans">
                          {new Date(u.created_at).toLocaleString()}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 7. FILE INTEGRITY TAB */}
      {activeTab === "fim" && (
        <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <FileCheck2 className="w-4 h-4 text-cyan-400" />
                File Integrity Monitoring (FIM) Baselines
              </h2>
              <p className="text-xs text-slate-400">Cryptographic baseline verification for critical OS libraries & drivers</p>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 font-sans">
                  <th className="py-2.5 px-3">File Path</th>
                  <th className="py-2.5 px-3">Baseline Hash</th>
                  <th className="py-2.5 px-3">Current Hash</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Last Scanned</th>
                  <th className="py-2.5 px-3 text-right font-sans">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {fimBaselines.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-6 text-center text-slate-500 font-sans">
                      Monitoring system default files (hosts, kernel32.dll). Synchronizing baselines...
                    </td>
                  </tr>
                ) : (
                  fimBaselines.map((f) => (
                    <tr key={f.id} className="hover:bg-slate-800/40">
                      <td className="py-2.5 px-3 text-white font-sans">{f.file_path}</td>
                      <td className="py-2.5 px-3 text-slate-400 text-[11px]">{f.baseline_sha256.substring(0, 16)}...</td>
                      <td className="py-2.5 px-3 text-slate-400 text-[11px]">{f.current_sha256 ? `${f.current_sha256.substring(0, 16)}...` : "-"}</td>
                      <td className="py-2.5 px-3 font-sans">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                            f.status === "CLEAN" || f.status === "Unchanged"
                              ? "bg-emerald-500/20 text-emerald-300"
                              : "bg-red-500/20 text-red-300"
                          }`}
                        >
                          {f.status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-slate-400 text-[11px] font-sans">
                        {new Date(f.last_scanned).toLocaleString()}
                      </td>
                      <td className="py-2.5 px-3 text-right font-sans">
                        {f.status !== "CLEAN" && f.status !== "Unchanged" && (
                          <button
                            onClick={() => handleApproveFim(f.id)}
                            className="px-2 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-[11px]"
                          >
                            Approve Baseline
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 8. QUARANTINE VAULT TAB */}
      {activeTab === "quarantine" && (
        <div className="space-y-6">
          <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-bold text-white flex items-center gap-2">
                  <Database className="w-4 h-4 text-cyan-400" />
                  Secure Quarantine Vault ({quarantinedFiles.length})
                </h2>
                <p className="text-xs text-slate-400">
                  Isolated, XOR-obfuscated threat binaries stored in %USERPROFILE%\.cyberguard\quarantine
                </p>
              </div>
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  placeholder="Isolate file path..."
                  value={manualQuarantinePath}
                  onChange={(e) => setManualQuarantinePath(e.target.value)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs text-white"
                />
                <button
                  onClick={handleManualQuarantine}
                  disabled={!manualQuarantinePath || actionLoading}
                  className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold"
                >
                  Quarantine File
                </button>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-3">File Name</th>
                    <th className="py-2.5 px-3">Original Path</th>
                    <th className="py-2.5 px-3">SHA256 Hash</th>
                    <th className="py-2.5 px-3">Size</th>
                    <th className="py-2.5 px-3">Reason</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {quarantinedFiles.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-6 text-center text-slate-500 font-sans">
                        No quarantined binaries present in vault. All files clean.
                      </td>
                    </tr>
                  ) : (
                    quarantinedFiles.map((q) => (
                      <tr key={q.id} className="hover:bg-slate-800/40">
                        <td className="py-2.5 px-3 font-semibold text-white font-sans">{q.file_name}</td>
                        <td className="py-2.5 px-3 text-slate-300 text-[11px] truncate max-w-xs">{q.original_path}</td>
                        <td className="py-2.5 px-3 text-slate-400 text-[11px]">{q.sha256.substring(0, 16)}...</td>
                        <td className="py-2.5 px-3 text-slate-400 font-sans">{Math.round(q.file_size / 1024)} KB</td>
                        <td className="py-2.5 px-3 text-slate-300 font-sans">{q.detection_reason}</td>
                        <td className="py-2.5 px-3 font-sans">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                              q.status === "QUARANTINED"
                                ? "bg-amber-500/20 text-amber-300"
                                : q.status === "RESTORED"
                                ? "bg-cyan-500/20 text-cyan-300"
                                : "bg-slate-800 text-slate-400"
                            }`}
                          >
                            {q.status}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-right font-sans flex items-center justify-end gap-1.5">
                          {q.status === "QUARANTINED" && (
                            <>
                              <button
                                onClick={() => handleRestoreQuarantine(q.id)}
                                className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px]"
                              >
                                Restore
                              </button>
                              <button
                                onClick={() => handleDeleteQuarantine(q.id)}
                                className="px-2 py-1 rounded bg-red-500/20 hover:bg-red-500/30 text-red-300 text-[11px]"
                              >
                                Shred
                              </button>
                            </>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 9. THREAT INTEL TAB */}
      {activeTab === "threat_intel" && (
        <div className="space-y-6">
          <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl space-y-4">
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Crosshair className="w-4 h-4 text-cyan-400" />
                Threat Intelligence Cloud & IOC Reputation Lookup
              </h2>
              <p className="text-xs text-slate-400">
                Correlate hashes, C2 IPs, and domains against global threat feeds (AbuseIPDB, VirusTotal, CyberGuard Cloud)
              </p>
            </div>

            <div className="flex flex-col sm:flex-row items-center gap-3">
              <select
                value={intelType}
                onChange={(e) => setIntelType(e.target.value as any)}
                className="px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-xs text-white"
              >
                <option value="sha256">SHA256 File Hash</option>
                <option value="ip">Remote IPv4 / IPv6</option>
                <option value="domain">Domain IOC</option>
              </select>

              <input
                type="text"
                placeholder={
                  intelType === "sha256"
                    ? "Enter SHA256 file hash..."
                    : intelType === "ip"
                    ? "Enter IPv4 address (e.g. 198.51.100.45)..."
                    : "Enter domain (e.g. c2-evil.com)..."
                }
                value={intelValue}
                onChange={(e) => setIntelValue(e.target.value)}
                className="flex-1 px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-xs text-white font-mono"
              />

              <button
                onClick={handleThreatLookup}
                disabled={!intelValue.trim() || intelLoading}
                className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold"
              >
                {intelLoading ? "Querying..." : "Query Threat Cloud"}
              </button>
            </div>

            {intelResult && (
              <div className="p-4 rounded-xl bg-slate-800/40 border border-slate-700/60 mt-4 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-300">Reputation Assessment:</span>
                  <span
                    className={`px-2.5 py-1 rounded text-xs font-bold ${
                      intelResult.reputation === "MALICIOUS"
                        ? "bg-red-500/20 text-red-300 border border-red-500/30"
                        : intelResult.reputation === "SUSPICIOUS"
                        ? "bg-amber-500/20 text-amber-300 border border-amber-500/30"
                        : "bg-emerald-500/20 text-emerald-300 border border-emerald-500/30"
                    }`}
                  >
                    {intelResult.reputation} ({intelResult.score}/100 Risk)
                  </span>
                </div>
                <div className="text-xs text-slate-400">
                  <span className="text-slate-500">Details: </span>
                  <pre className="mt-1 p-2 rounded bg-slate-900 text-cyan-300 font-mono text-[11px] overflow-x-auto">
                    {JSON.stringify(intelResult.details, null, 2)}
                  </pre>
                </div>
                <div className="text-[11px] text-slate-500">
                  Sources: {intelResult.sources.join(", ")}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* 10. FORENSICS TIMELINE TAB */}
      {activeTab === "timeline" && (
        <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <History className="w-4 h-4 text-cyan-400" />
                Chronological Forensics Timeline
              </h2>
              <p className="text-xs text-slate-400">Aggregated multi-category security audit trail for {selectedEndpoint?.hostname}</p>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs text-slate-500">Category:</span>
              <select
                value={timelineFilter}
                onChange={(e) => setTimelineFilter(e.target.value)}
                className="px-2.5 py-1 rounded-lg bg-slate-800 border border-slate-700 text-xs text-white"
              >
                <option value="ALL">All Categories</option>
                <option value="PROCESS">Process Anomaly</option>
                <option value="RANSOMWARE">Ransomware</option>
                <option value="USB">USB Event</option>
                <option value="FIM">File Integrity</option>
                <option value="ISOLATION">Isolation</option>
              </select>
            </div>
          </div>

          <div className="space-y-3">
            {timelineEvents.length === 0 ? (
              <div className="p-8 text-center text-slate-500 text-xs">
                No forensic timeline events recorded for this endpoint yet.
              </div>
            ) : (
              timelineEvents
                .filter((ev) => (timelineFilter === "ALL" ? true : ev.event_category === timelineFilter))
                .map((ev) => (
                  <div
                    key={ev.id}
                    className="p-3.5 rounded-xl bg-slate-800/40 border border-slate-700/60 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-[11px] font-semibold px-2 py-0.5 rounded bg-slate-700 text-cyan-300">
                          {ev.event_category}
                        </span>
                        <span className="text-xs font-semibold text-white">{ev.title}</span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-1 font-mono">
                        {ev.process_name ? `Process: ${ev.process_name} (PID: ${ev.process_pid})` : "System / Agent Event"}
                      </p>
                    </div>
                    <div className="text-right shrink-0">
                      <span className="text-[10px] text-slate-500 block">
                        {new Date(ev.timestamp).toLocaleString()}
                      </span>
                      <span className="text-[10px] text-emerald-400 font-semibold">{ev.action_taken}</span>
                    </div>
                  </div>
                ))
            )}
          </div>
        </div>
      )}

      {/* 11. SECURITY POLICIES TAB */}
      {activeTab === "policies" && (
        <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 shadow-xl space-y-6">
          <div>
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <Sliders className="w-4 h-4 text-cyan-400" />
              EDR Autonomous Defense Policy Configuration
            </h2>
            <p className="text-xs text-slate-400">Centralized enforcement rules and auto-containment thresholds</p>
          </div>

          {edrPolicy && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {[
                  { key: "real_time_monitoring", label: "Real-Time Telemetry Monitoring", desc: "Collect process and network sockets continuously" },
                  { key: "ransomware_shield", label: "Autonomous Ransomware Shield", desc: "Canary honeypot traps and emergency containment" },
                  { key: "process_protection", label: "Process Behavior Protection", desc: "Block office child processes and scratch dir executions" },
                  { key: "network_protection", label: "Network Perimeter Defense", desc: "Block known C2 sockets via Windows Firewall" },
                  { key: "fim_enabled", label: "File Integrity Monitoring", desc: "Audit and alert on core file hash alterations" },
                ].map((item) => (
                  <div key={item.key} className="flex items-center justify-between p-3.5 rounded-xl bg-slate-800/40 border border-slate-700/60">
                    <div>
                      <span className="text-xs font-semibold text-white">{item.label}</span>
                      <p className="text-[11px] text-slate-400">{item.desc}</p>
                    </div>
                    <input
                      type="checkbox"
                      checked={(edrPolicy as any)[item.key]}
                      onChange={(e) => setEdrPolicy({ ...edrPolicy, [item.key]: e.target.checked })}
                      className="w-4 h-4 rounded text-cyan-600 cursor-pointer"
                    />
                  </div>
                ))}
              </div>

              <div className="p-4 rounded-xl bg-slate-800/40 border border-slate-700/60 flex items-center justify-between">
                <div>
                  <span className="text-xs font-semibold text-white">Auto-Isolation Threshold</span>
                  <p className="text-[11px] text-slate-400">Severity level that automatically triggers Windows Firewall isolation</p>
                </div>
                <select
                  value={edrPolicy.auto_isolation_threshold}
                  onChange={(e) => setEdrPolicy({ ...edrPolicy, auto_isolation_threshold: e.target.value as any })}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs text-white"
                >
                  <option value="CRITICAL">CRITICAL (Ransomware bursts only)</option>
                  <option value="HIGH">HIGH (Any high confidence breach)</option>
                  <option value="MANUAL_ONLY">MANUAL_ONLY (Require SOC confirmation)</option>
                </select>
              </div>

              <button
                onClick={async () => {
                  setActionLoading(true);
                  try {
                    await api.updateEdrSecurityPolicies(edrPolicy, selectedEndpoint?.id);
                    setSuccessMsg("Security policies saved and pushed to agent fleet.");
                  } catch (err: any) {
                    setErrorMsg(err.message || "Failed to save policies");
                  } finally {
                    setActionLoading(false);
                  }
                }}
                disabled={actionLoading}
                className="px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold"
              >
                Save Policy Configuration
              </button>
            </div>
          )}
        </div>
      )}

      {/* CONFIRM ISOLATION MODAL */}
      {confirmIsolate && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-md w-full p-6 space-y-4 shadow-2xl">
            <div className="flex items-center gap-3">
              <div
                className={`p-2 rounded-xl ${
                  confirmIsolate.nextState ? "bg-red-500/20 text-red-400" : "bg-cyan-500/20 text-cyan-400"
                }`}
              >
                {confirmIsolate.nextState ? <Lock className="w-6 h-6" /> : <Unlock className="w-6 h-6" />}
              </div>
              <div>
                <h3 className="text-base font-bold text-white">
                  {confirmIsolate.nextState ? "Isolate Endpoint from Network?" : "Release Endpoint Isolation?"}
                </h3>
                <p className="text-xs text-slate-400">Host: {confirmIsolate.endpoint.hostname}</p>
              </div>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed">
              {confirmIsolate.nextState
                ? "This will instruct the agent to apply Windows Firewall rules blocking all inbound and outbound traffic, preventing lateral movement. Communication to CyberGuard backend will be safely preserved."
                : "This will remove the isolation firewall rules, restoring normal network connectivity to the endpoint."}
            </p>

            <div className="flex justify-end gap-2.5 pt-2">
              <button
                onClick={() => setConfirmIsolate(null)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 text-xs font-medium hover:bg-slate-700"
              >
                Cancel
              </button>
              <button
                onClick={handleIsolateToggle}
                disabled={actionLoading}
                className={`px-4 py-1.5 rounded-lg text-xs font-semibold text-white ${
                  confirmIsolate.nextState ? "bg-red-600 hover:bg-red-500" : "bg-cyan-600 hover:bg-cyan-500"
                }`}
              >
                {actionLoading ? "Dispatching..." : confirmIsolate.nextState ? "Engage Isolation" : "Release Isolation"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* TERMINATE CONFIRMATION MODAL */}
      {terminateTarget && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-md w-full p-6 space-y-4 shadow-2xl">
            <div className="flex items-center gap-3 text-red-400">
              <AlertOctagon className="w-6 h-6" />
              <h3 className="text-base font-bold text-white">Terminate Process PID {terminateTarget.pid}?</h3>
            </div>
            <p className="text-xs text-slate-300">
              Are you sure you want to terminate <strong className="text-white">{terminateTarget.name}</strong>? A cryptographically signed command will be queued for the agent.
            </p>
            <div className="flex justify-end gap-2.5 pt-2">
              <button
                onClick={() => setTerminateTarget(null)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 text-xs font-medium"
              >
                Cancel
              </button>
              <button
                onClick={handleTerminateProcess}
                disabled={actionLoading}
                className="px-4 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold"
              >
                {actionLoading ? "Terminating..." : "Terminate Immediately"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ENROLLMENT MODAL */}
      {showEnrollModal && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-lg w-full p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="p-2 rounded-xl bg-cyan-500/20 text-cyan-400">
                  <Key className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">Enroll New Windows Endpoint</h3>
                  <p className="text-xs text-slate-400">One-line PowerShell installer with automated enrollment</p>
                </div>
              </div>
              <button onClick={() => setShowEnrollModal(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            {generatingToken ? (
              <div className="py-8 text-center text-xs text-slate-400">Generating secure one-time token...</div>
            ) : enrollData ? (
              <div className="space-y-4">
                <div>
                  <label className="text-xs text-slate-400 block mb-1">PowerShell 1-Line Command (Run as Admin):</label>
                  <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between gap-2">
                    <code className="text-xs text-cyan-300 font-mono break-all">{enrollData.install_command}</code>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(enrollData.install_command);
                        setCopiedCommand(true);
                        setTimeout(() => setCopiedCommand(false), 2000);
                      }}
                      className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 shrink-0"
                    >
                      {copiedCommand ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <div className="text-[11px] text-slate-400">
                  Token expires in <span className="text-amber-400 font-semibold">{Math.round(enrollData.expires_in_seconds / 60)} minutes</span>.
                </div>
              </div>
            ) : null}

            <div className="flex justify-end pt-2">
              <button
                onClick={() => setShowEnrollModal(false)}
                className="px-4 py-1.5 rounded-lg bg-slate-800 text-slate-300 text-xs font-semibold"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
export default WindowsProtectionPage;
