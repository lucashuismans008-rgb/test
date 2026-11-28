import React, { useState, useEffect, useRef } from "react";
import {
  Laptop, Shield, Activity, RefreshCw, Key, CheckCircle2,
  AlertOctagon, ShieldAlert, FileCheck2, Lock, Unlock, Terminal,
  AlertTriangle, Usb, History, Search, Radio, Sliders, ChevronRight,
  Plus, Copy, Check, Download, Trash2, KeyRound
} from "lucide-react";
import { api } from "../services/api";
import { Endpoint } from "../types";

interface EndpointAlertItem {
  id: number;
  alert_type: string;
  severity: string;
  title: string;
  description: string;
  evidence?: string;
  mitre_tactic?: string;
  status: string;
  created_at: string;
}

interface StartupItem {
  id: number;
  name: string;
  command: string;
  location: string;
  sha256?: string;
  is_suspicious: boolean;
}

interface FimItem {
  id: number;
  file_path: string;
  baseline_sha256: string;
  current_sha256: string;
  status: string;
  last_checked: string;
}

interface TimelineItem {
  id: number;
  timestamp: string;
  event_category: string;
  title: string;
  process_name?: string;
  process_pid?: number;
  parent_process?: string;
  evidence?: any;
  confidence: number;
  severity: string;
  action_taken: string;
  approved_by?: string;
}

interface UsbEventItem {
  id: number;
  device_id: string;
  friendly_name?: string;
  device_type: string;
  action: string;
  is_allowed: boolean;
  vendor_id?: string;
  product_id?: string;
  created_at: string;
}

interface OverviewStats {
  total_endpoints: number;
  online_endpoints: number;
  offline_endpoints: number;
  isolated_endpoints: number;
  high_risk_endpoints: number;
  defender_protected_count: number;
  firewall_active_count: number;
  active_ransomware_alerts: number;
  system_health_pct: number;
}

export const WindowsProtectionPage: React.FC = () => {
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [loading, setLoading] = useState(false);
  const [searchTerm, setSearchTerm] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("ALL");

  const [stats, setStats] = useState<OverviewStats | null>(null);
  const [selectedEndpoint, setSelectedEndpoint] = useState<Endpoint | null>(null);
  const [inspectorTab, setInspectorTab] = useState<"timeline" | "processes" | "alerts" | "usb" | "startup" | "fim">("timeline");

  const [timelineEvents, setTimelineEvents] = useState<TimelineItem[]>([]);
  const [processes, setProcesses] = useState<any[]>([]);
  const [alerts, setAlerts] = useState<EndpointAlertItem[]>([]);
  const [usbEvents, setUsbEvents] = useState<UsbEventItem[]>([]);
  const [startups, setStartups] = useState<StartupItem[]>([]);
  const [fimRecords, setFimRecords] = useState<FimItem[]>([]);
  const [loadingTelemetry, setLoadingTelemetry] = useState(false);

  const [confirmIsolate, setConfirmIsolate] = useState<{ endpoint: Endpoint; nextState: boolean } | null>(null);
  const [isolating, setIsolating] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");

  // USB Policy state
  const [showUsbPolicyModal, setShowUsbPolicyModal] = useState(false);
  const [usbPolicyMode, setUsbPolicyMode] = useState("ALLOW_ALL");
  const [authorizedDevicesInput, setAuthorizedDevicesInput] = useState("");
  const [savingPolicy, setSavingPolicy] = useState(false);

  // Real-time WebSocket Alert Banner
  const [liveAlert, setLiveAlert] = useState<{ event: string; endpoint?: string; title?: string; time: string } | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  // Device Enrollment Modal State
  const [showEnrollModal, setShowEnrollModal] = useState(false);
  const [enrollData, setEnrollData] = useState<{
    enrollment_token: string;
    expires_at: string;
    expires_in_seconds: number;
    install_command: string;
    download_url: string;
    instructions?: string;
  } | null>(null);
  const [generatingToken, setGeneratingToken] = useState(false);
  const [copiedToken, setCopiedToken] = useState(false);
  const [copiedCommand, setCopiedCommand] = useState(false);
  const [enrollDeviceName, setEnrollDeviceName] = useState("");
  const [initialEndpointCount, setInitialEndpointCount] = useState(0);
  const [newlyEnrolledHost, setNewlyEnrolledHost] = useState<string | null>(null);

  const fetchOverview = async () => {
    try {
      const s = await api.getEndpointOverviewStats();
      setStats(s);
    } catch (e) {
      console.debug("Could not fetch overview stats", e);
    }
  };

  const fetchEndpoints = async () => {
    setLoading(true);
    try {
      const data = await api.listEndpoints();
      setEndpoints(data);
      await fetchOverview();
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const fetchUsbPolicy = async () => {
    try {
      const pol = await api.getUsbPolicy();
      if (pol) {
        setUsbPolicyMode(pol.policy_mode || "ALLOW_ALL");
        setAuthorizedDevicesInput((pol.authorized_devices || []).join(", "));
      }
    } catch (e) {
      console.debug("Could not fetch USB policy", e);
    }
  };

  useEffect(() => {
    fetchEndpoints();
    fetchUsbPolicy();

    // Establish WebSocket connection for real-time EDR alerts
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
    const token = localStorage.getItem("cyberguard_token") || "";
    const wsUrl = `${wsProtocol}//${wsHost}/api/v1/ws/alerts?token=${encodeURIComponent(token)}`;

    try {
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data);
          if (payload.type === "SECURITY_ALERT") {
            const alertData = payload.data || {};
            setLiveAlert({
              event: alertData.event || "SECURITY_ALERT",
              endpoint: alertData.endpoint || "Workstation",
              title: alertData.title || alertData.device || "Anomalous Security Telemetry",
              time: new Date().toLocaleTimeString()
            });
            // Auto refresh fleet metrics
            fetchEndpoints();
          }
        } catch (err) {
          console.debug("WS parse error", err);
        }
      };

      ws.onerror = () => {
        console.debug("WebSocket live stream notice: standalone mode or backend ws unavailable.");
      };
    } catch (e) {
      console.debug("WS connection error", e);
    }

    return () => {
      if (wsRef.current) {
        wsRef.current.close();
      }
    };
  }, []);

  const handleInspect = async (ep: Endpoint) => {
    setSelectedEndpoint(ep);
    setInspectorTab("timeline");
    setLoadingTelemetry(true);
    setErrorMsg("");
    try {
      const [tl, procs, alts, usb, st, fim] = await Promise.all([
        api.getEndpointTimeline(ep.id).catch(() => []),
        api.getEndpointProcesses(ep.id).catch(() => []),
        api.getEndpointAlerts(ep.id).catch(() => []),
        api.getEndpointUsbEvents(ep.id).catch(() => []),
        api.getEndpointStartup(ep.id).catch(() => []),
        api.getEndpointFim(ep.id).catch(() => []),
      ]);
      setTimelineEvents(tl);
      setProcesses(procs);
      setAlerts(alts);
      setUsbEvents(usb);
      setStartups(st);
      setFimRecords(fim);
    } catch (e: unknown) {
      setErrorMsg(e instanceof Error ? e.message : "Failed to load EDR telemetry");
    } finally {
      setLoadingTelemetry(false);
    }
  };

  const executeIsolation = async () => {
    if (!confirmIsolate) return;
    setIsolating(true);
    setErrorMsg("");
    try {
      await api.isolateEndpoint(confirmIsolate.endpoint.id, confirmIsolate.nextState);
      setConfirmIsolate(null);
      await fetchEndpoints();
      if (selectedEndpoint && selectedEndpoint.id === confirmIsolate.endpoint.id) {
        setSelectedEndpoint({ ...selectedEndpoint, isolation_status: confirmIsolate.nextState });
      }
    } catch (e: unknown) {
      setErrorMsg(e instanceof Error ? e.message : "Isolation action denied — Owner or Administrator role required.");
    } finally {
      setIsolating(false);
    }
  };

  const handleSaveUsbPolicy = async () => {
    setSavingPolicy(true);
    try {
      const devs = authorizedDevicesInput
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      await api.updateUsbPolicy({
        policy_mode: usbPolicyMode,
        authorized_devices: devs,
        block_unauthorized_usb: usbPolicyMode !== "ALLOW_ALL"
      });
      setShowUsbPolicyModal(false);
      await fetchUsbPolicy();
    } catch (e: unknown) {
      setErrorMsg(e instanceof Error ? e.message : "Failed to update USB perimeter policy");
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleOpenEnrollModal = async () => {
    setShowEnrollModal(true);
    setGeneratingToken(true);
    setInitialEndpointCount(endpoints.length);
    setNewlyEnrolledHost(null);
    try {
      const data = await api.generateEnrollmentToken(enrollDeviceName || "Windows Workstation");
      setEnrollData(data);
    } catch (e: unknown) {
      setErrorMsg(e instanceof Error ? e.message : "Failed to generate enrollment token");
    } finally {
      setGeneratingToken(false);
    }
  };

  const handleCopy = (text: string, type: "token" | "command") => {
    navigator.clipboard.writeText(text);
    if (type === "token") {
      setCopiedToken(true);
      setTimeout(() => setCopiedToken(false), 2000);
    } else {
      setCopiedCommand(true);
      setTimeout(() => setCopiedCommand(false), 2000);
    }
  };

  const handleRevokeEndpoint = async (id: number, hostname: string) => {
    if (!window.confirm(`Revoke registration for '${hostname}'? The agent will no longer be authenticated to send telemetry.`)) {
      return;
    }
    try {
      await api.revokeEndpoint(id);
      await fetchEndpoints();
    } catch (e: unknown) {
      setErrorMsg(e instanceof Error ? e.message : "Failed to revoke endpoint");
    }
  };

  // Poll while enrollment modal is open to detect the newly connected device
  useEffect(() => {
    if (!showEnrollModal) return;
    const interval = setInterval(async () => {
      try {
        const latest = await api.listEndpoints();
        if (latest.length > initialEndpointCount) {
          const newest = latest[0] || latest[latest.length - 1];
          setNewlyEnrolledHost(newest.hostname);
          setEndpoints(latest);
          fetchOverview();
        }
      } catch {
        // ignore poll errors
      }
    }, 3000);
    return () => clearInterval(interval);
  }, [showEnrollModal, initialEndpointCount]);

  const getRiskColor = (score: number = 0) => {
    if (score >= 70) return { bar: "bg-red-500", text: "text-red-400" };
    if (score >= 40) return { bar: "bg-amber-500", text: "text-amber-400" };
    return { bar: "bg-emerald-500", text: "text-emerald-400" };
  };

  const filteredEndpoints = endpoints.filter((ep) => {
    const term = searchTerm.toLowerCase();
    const matchSearch =
      ep.hostname.toLowerCase().includes(term) ||
      (ep.ip_address || "").toLowerCase().includes(term) ||
      (ep.os_name || "").toLowerCase().includes(term);

    if (!matchSearch) return false;

    if (statusFilter === "ONLINE") return ep.status === "Online";
    if (statusFilter === "OFFLINE") return ep.status === "Offline";
    if (statusFilter === "ISOLATED") return ep.isolation_status === true;
    if (statusFilter === "HIGH_RISK") return (ep.risk_score || 0) >= 60;
    return true;
  });

  return (
    <div className="space-y-6">
      {/* Live WebSocket Alert Toast */}
      {liveAlert && (
        <div className="p-3.5 rounded-xl bg-red-950/90 border border-red-500/50 text-red-200 text-xs flex items-center justify-between shadow-2xl animate-pulse">
          <div className="flex items-center space-x-3">
            <Radio className="w-4 h-4 text-red-400 animate-ping" />
            <div>
              <span className="font-bold text-white uppercase font-mono tracking-wider mr-2">
                LIVE SOC TELEMETRY [{liveAlert.event}]:
              </span>
              <span>{liveAlert.title} on host <strong className="text-cyan-300">{liveAlert.endpoint}</strong> at {liveAlert.time}</span>
            </div>
          </div>
          <button
            onClick={() => setLiveAlert(null)}
            className="text-red-400 hover:text-white px-2 py-1 text-sm font-bold"
          >
            ✕
          </button>
        </div>
      )}

      {/* Header and Controls */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 border-b border-slate-800 gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
            <span>Windows Protection & Real-Time EDR</span>
            <span className="text-[10px] bg-cyan-950 text-cyan-400 border border-cyan-800/50 px-2 py-0.5 rounded font-mono">
              PHASE 5 REAL-TIME THREAT DEFENSE
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Real-time defensive endpoint detection: ransomware behavior, process tree parent-child anomalies, USB access policy, and forensic incident timeline.
          </p>
        </div>
        <div className="flex items-center space-x-2">
          <button
            onClick={handleOpenEnrollModal}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium transition-colors shadow-lg shadow-cyan-600/20"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add Device</span>
          </button>
          <button
            onClick={() => setShowUsbPolicyModal(true)}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-cyan-500/30 rounded-lg text-xs font-medium transition-colors"
          >
            <Usb className="w-3.5 h-3.5 text-cyan-400" />
            <span>USB Policies</span>
          </button>
          <button
            onClick={fetchEndpoints}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-medium transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Refresh Fleet</span>
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-xs flex items-center justify-between">
          <span className="flex items-center gap-2"><AlertTriangle className="w-4 h-4" /> {errorMsg}</span>
          <button onClick={() => setErrorMsg("")} className="text-red-300 hover:text-white">✕</button>
        </div>
      )}

      {/* Fleet Overview Metrics */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-md">
          <div className="text-[11px] text-slate-400 font-medium">Connected Workstations</div>
          <div className="text-2xl font-bold font-mono text-slate-100 mt-1">
            {stats ? stats.total_endpoints : endpoints.length}
          </div>
          <div className="text-[10px] text-slate-500 mt-1 flex items-center gap-2">
            <span className="text-emerald-400">● {stats?.online_endpoints ?? 0} Online</span>
            <span className="text-slate-500">|</span>
            <span className="text-amber-400">● {stats?.offline_endpoints ?? 0} Offline</span>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-md">
          <div className="text-[11px] text-slate-400 font-medium">Active Ransomware Alerts</div>
          <div className={`text-2xl font-bold font-mono mt-1 ${(stats?.active_ransomware_alerts ?? 0) > 0 ? "text-red-400" : "text-emerald-400"}`}>
            {stats?.active_ransomware_alerts ?? 0}
          </div>
          <div className="text-[10px] text-slate-500 mt-1">
            {(stats?.active_ransomware_alerts ?? 0) > 0 ? "Mass encryption / VSS tamper detected" : "Zero active behavioral infections"}
          </div>
        </div>

        <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-md">
          <div className="text-[11px] text-slate-400 font-medium">Defender & Firewall Health</div>
          <div className="text-2xl font-bold font-mono text-cyan-400 mt-1">
            {stats ? `${stats.system_health_pct}%` : "100%"}
          </div>
          <div className="text-[10px] text-slate-500 mt-1 truncate">
            {stats?.defender_protected_count ?? 0} Defender Active · {stats?.firewall_active_count ?? 0} Firewalls ON
          </div>
        </div>

        <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-md">
          <div className="text-[11px] text-slate-400 font-medium">High Risk / Isolated Hosts</div>
          <div className="text-2xl font-bold font-mono text-amber-400 mt-1">
            {stats ? `${stats.high_risk_endpoints} / ${stats.isolated_endpoints}` : "0 / 0"}
          </div>
          <div className="text-[10px] text-slate-500 mt-1">
            Elevated EDR posture or contained hosts
          </div>
        </div>
      </div>

      {/* Companion Agent Connection Banner */}
      <div className="p-4 rounded-xl bg-slate-900/90 border border-cyan-500/30 shadow-lg flex flex-col md:flex-row items-center justify-between gap-4">
        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-lg bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400 shrink-0">
            <Key className="w-5 h-5" />
          </div>
          <div>
            <div className="text-xs font-bold text-slate-200">Connect Windows Workstation (CyberGuard Real-Time Agent)</div>
            <div className="text-[11px] text-slate-400">
              Deploy genuine Windows endpoint agent with continuous telemetry, process tree tracking, and threat detection.
            </div>
          </div>
        </div>
        <div className="flex items-center space-x-3">
          <button
            onClick={handleOpenEnrollModal}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-semibold shadow-md shadow-cyan-600/20 transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Enroll New Device</span>
          </button>
        </div>
      </div>

      {/* Search & Filter Bar */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-3">
        <div className="relative w-full sm:w-72">
          <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-500" />
          <input
            type="text"
            placeholder="Search hostname, IP, OS..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full pl-9 pr-3 py-1.5 bg-slate-900 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex items-center space-x-1.5 self-start sm:self-auto overflow-x-auto w-full sm:w-auto">
          {["ALL", "ONLINE", "OFFLINE", "HIGH_RISK", "ISOLATED"].map((mode) => (
            <button
              key={mode}
              onClick={() => setStatusFilter(mode)}
              className={`px-2.5 py-1 rounded text-[11px] font-mono transition-colors ${
                statusFilter === mode
                  ? "bg-cyan-600 text-white font-bold"
                  : "bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800"
              }`}
            >
              {mode.replace("_", " ")}
            </button>
          ))}
        </div>
      </div>

      {/* Endpoints Table */}
      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-950/60 text-slate-400 uppercase font-mono text-[10px] border-b border-slate-800">
            <tr>
              <th className="py-2.5 px-4">Hostname</th>
              <th className="py-2.5 px-4">OS / IP</th>
              <th className="py-2.5 px-4">Defender Posture</th>
              <th className="py-2.5 px-4">Windows Firewall</th>
              <th className="py-2.5 px-4">EDR Risk Score</th>
              <th className="py-2.5 px-4">Containment</th>
              <th className="py-2.5 px-4">Status</th>
              <th className="py-2.5 px-4">Forensics</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60 font-mono">
            {filteredEndpoints.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-12 text-center text-slate-500 font-sans">
                  {endpoints.length === 0 ? (
                    <div className="space-y-3">
                      <div className="w-12 h-12 rounded-xl bg-slate-800/80 border border-slate-700/60 mx-auto flex items-center justify-center text-slate-400">
                        <Laptop className="w-6 h-6" />
                      </div>
                      <div className="text-base font-semibold text-slate-300">No endpoints registered.</div>
                      <p className="text-xs text-slate-500 max-w-sm mx-auto">
                        No Windows endpoints have registered with the SOC yet. Generate an enrollment token to deploy the CyberGuard EDR agent.
                      </p>
                      <button
                        onClick={handleOpenEnrollModal}
                        className="inline-flex items-center space-x-1.5 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-semibold shadow-lg shadow-cyan-600/20 transition-colors"
                      >
                        <Plus className="w-3.5 h-3.5" />
                        <span>Add First Device</span>
                      </button>
                    </div>
                  ) : (
                    "No matching workstations found."
                  )}
                </td>
              </tr>
            ) : (
              filteredEndpoints.map((ep) => {
                const riskScore = ep.risk_score ?? 10;
                const riskColor = getRiskColor(riskScore);
                return (
                  <tr key={ep.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 px-4 font-bold text-cyan-400">
                      <div className="flex items-center gap-2">
                        <Laptop className="w-4 h-4 text-slate-400" />
                        <span>{ep.hostname}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4 text-slate-300 font-sans">
                      <div>{ep.os_name}</div>
                      <div className="text-[10px] text-slate-500 font-mono">{ep.ip_address || "127.0.0.1"}</div>
                    </td>
                    <td className="py-3 px-4 font-sans">
                      <div className={`flex items-center space-x-1.5 text-[11px] ${ep.defender_status.toLowerCase().includes("warning") ? "text-amber-400" : "text-emerald-400"}`}>
                        {ep.defender_status.toLowerCase().includes("warning") ? <AlertOctagon className="w-3.5 h-3.5 shrink-0" /> : <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />}
                        <span>{ep.defender_status}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4 font-sans">
                      <div className={`flex items-center space-x-1.5 text-[11px] ${ep.firewall_status.toLowerCase().includes("warning") ? "text-amber-400" : "text-emerald-400"}`}>
                        {ep.firewall_status.toLowerCase().includes("warning") ? <AlertOctagon className="w-3.5 h-3.5 shrink-0" /> : <Shield className="w-3.5 h-3.5 shrink-0" />}
                        <span className="truncate max-w-xs">{ep.firewall_status}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center space-x-2">
                        <div className="w-16 bg-slate-800 rounded-full h-1.5 overflow-hidden">
                          <div className={`h-full ${riskColor.bar}`} style={{ width: `${Math.min(100, riskScore)}%` }} />
                        </div>
                        <span className={`text-[11px] font-bold ${riskColor.text}`}>{Math.round(riskScore)}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      {ep.isolation_status ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-red-950 text-red-400 border border-red-800/50">
                          <Lock className="w-3 h-3" /> ISOLATED
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-medium bg-emerald-950/60 text-emerald-400 border border-emerald-800/30">
                          <Unlock className="w-3 h-3" /> Connected
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-sans">
                      <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-medium ${
                        ep.status === "Online" ? "bg-emerald-500/10 text-emerald-400" : "bg-slate-800 text-slate-400"
                      }`}>
                        {ep.status}
                      </span>
                    </td>
                    <td className="py-3 px-4 flex items-center space-x-1.5">
                      <button
                        onClick={() => handleInspect(ep)}
                        className="px-2.5 py-1 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 rounded text-[11px] font-sans font-medium transition-colors"
                      >
                        Investigate
                      </button>
                      <button
                        onClick={() => handleRevokeEndpoint(ep.id, ep.hostname)}
                        title="Revoke endpoint authorization"
                        className="p-1 text-slate-500 hover:text-red-400 hover:bg-red-500/10 border border-transparent hover:border-red-500/30 rounded transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* EDR Investigation Modal */}
      {selectedEndpoint && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-5xl w-full p-5 shadow-2xl space-y-4 max-h-[90vh] flex flex-col">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800 shrink-0">
              <div className="flex items-center gap-3">
                <Shield className="w-5 h-5 text-cyan-400" />
                <div>
                  <span className="font-bold text-slate-200 text-sm">
                    {selectedEndpoint.hostname} — Forensics & EDR Telemetry
                  </span>
                  <div className="text-[11px] text-slate-400 font-mono">
                    OS: {selectedEndpoint.os_name} · IP: {selectedEndpoint.ip_address || "127.0.0.1"} · Risk Score: {Math.round(selectedEndpoint.risk_score ?? 10)}/100 · {selectedEndpoint.isolation_status ? "CONTAINED" : "Network Connected"}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setConfirmIsolate({ endpoint: selectedEndpoint, nextState: !selectedEndpoint.isolation_status })}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 border ${
                    selectedEndpoint.isolation_status
                      ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                      : "bg-red-500/10 border-red-500/30 text-red-400"
                  }`}
                >
                  {selectedEndpoint.isolation_status ? <><Unlock className="w-3.5 h-3.5" /> Release Host</> : <><Lock className="w-3.5 h-3.5" /> Isolate Host</>}
                </button>
                <button onClick={() => setSelectedEndpoint(null)} className="text-slate-400 hover:text-slate-200 px-2 py-1 text-sm">✕</button>
              </div>
            </div>

            {/* Tabs */}
            <div className="flex gap-1 bg-slate-950 border border-slate-800 p-1 rounded-lg w-fit shrink-0 overflow-x-auto">
              {[
                { id: "timeline", label: `Timeline (${timelineEvents.length})`, icon: History },
                { id: "processes", label: `Processes (${processes.length})`, icon: Activity },
                { id: "usb", label: `USB Events (${usbEvents.length})`, icon: Usb },
                { id: "alerts", label: `EDR Alerts (${alerts.length})`, icon: ShieldAlert },
                { id: "startup", label: `Startup Keys (${startups.length})`, icon: Terminal },
                { id: "fim", label: `File Integrity (${fimRecords.length})`, icon: FileCheck2 },
              ].map((t) => {
                const Icon = t.icon;
                return (
                  <button
                    key={t.id}
                    onClick={() => setInspectorTab(t.id as typeof inspectorTab)}
                    className={`flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium transition-colors ${
                      inspectorTab === t.id ? "bg-cyan-600 text-white" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                    <span>{t.label}</span>
                  </button>
                );
              })}
            </div>

            {/* Tab Body */}
            <div className="overflow-y-auto flex-1 font-mono text-xs">
              {loadingTelemetry ? (
                <div className="flex items-center justify-center h-40 text-slate-400">
                  <RefreshCw className="w-4 h-4 mr-2 animate-spin" /> Loading endpoint telemetry...
                </div>
              ) : inspectorTab === "timeline" ? (
                <div className="space-y-3 font-sans pr-2">
                  {timelineEvents.length === 0 ? (
                    <p className="text-slate-500 py-8 text-center font-mono">No chronological timeline events recorded yet for this endpoint.</p>
                  ) : (
                    timelineEvents.map((ev) => (
                      <div key={ev.id} className="relative pl-6 pb-3 border-l-2 border-slate-800 last:border-l-0">
                        <div className={`absolute -left-[9px] top-0 w-4 h-4 rounded-full border-2 ${
                          ev.severity === "CRITICAL" ? "bg-red-500 border-red-950" :
                          ev.severity === "HIGH" ? "bg-amber-500 border-amber-950" : "bg-cyan-500 border-cyan-950"
                        }`} />
                        <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3">
                          <div className="flex items-center justify-between gap-2 mb-1">
                            <span className="font-bold text-slate-100 text-xs flex items-center gap-2">
                              <span>{ev.title}</span>
                              <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-slate-800 text-cyan-400">
                                {ev.event_category}
                              </span>
                            </span>
                            <div className="flex items-center gap-2">
                              <span className="text-[10px] font-mono text-slate-500">{new Date(ev.timestamp).toLocaleString()}</span>
                              <span className={`text-[10px] px-2 py-0.5 rounded font-mono font-bold ${
                                ev.severity === "CRITICAL" ? "bg-red-950 text-red-400 border border-red-800/50" :
                                ev.severity === "HIGH" ? "bg-amber-950 text-amber-400 border border-amber-800/50" :
                                "bg-slate-800 text-slate-300"
                              }`}>
                                {ev.severity} ({ev.confidence}%)
                              </span>
                            </div>
                          </div>
                          {(ev.process_name || ev.parent_process) && (
                            <div className="text-[11px] text-slate-400 font-mono mb-1">
                              Process: <span className="text-cyan-300 font-semibold">{ev.process_name || "N/A"}</span>
                              {ev.process_pid ? ` (PID: ${ev.process_pid})` : ""}
                              {ev.parent_process ? ` · Parent: ${ev.parent_process}` : ""}
                            </div>
                          )}
                          {ev.evidence && (
                            <div className="text-[11px] text-slate-400 font-mono bg-slate-900 p-2 rounded border border-slate-800/50 mt-1 truncate">
                              Evidence: {typeof ev.evidence === "object" ? JSON.stringify(ev.evidence) : String(ev.evidence)}
                            </div>
                          )}
                          <div className="text-[10px] text-slate-500 mt-1 flex items-center justify-between">
                            <span>Action Taken: <strong className="text-slate-300 font-mono">{ev.action_taken}</strong></span>
                            {ev.approved_by && <span>Approved By: <strong className="text-cyan-400">{ev.approved_by}</strong></span>}
                          </div>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              ) : inspectorTab === "processes" ? (
                <table className="w-full text-left">
                  <thead className="bg-slate-950 text-slate-400 uppercase text-[10px] sticky top-0 border-b border-slate-800">
                    <tr>
                      <th className="py-2 px-3">PID / PPID</th>
                      <th className="py-2 px-3">Process Name</th>
                      <th className="py-2 px-3">Parent Process</th>
                      <th className="py-2 px-3">CPU / Mem</th>
                      <th className="py-2 px-3">Behavior & Anomaly</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/50">
                    {processes.map((p, idx) => (
                      <tr key={idx} className={p.is_suspicious ? "bg-red-500/10" : "hover:bg-slate-800/40"}>
                        <td className="py-2 px-3 text-cyan-400 font-bold">
                          {p.pid} <span className="text-slate-500 text-[10px]">({p.ppid ?? "-"})</span>
                        </td>
                        <td className="py-2 px-3 text-slate-200">{p.name}</td>
                        <td className="py-2 px-3 text-slate-400">{p.parent_name || "-"}</td>
                        <td className="py-2 px-3">{p.cpu_percent}% / {p.memory_mb} MB</td>
                        <td className="py-2 px-3">
                          {p.is_suspicious ? (
                            <span className="text-red-400 font-semibold">{p.anomaly_type || p.flags || "Suspicious"}</span>
                          ) : (
                            <span className="text-slate-500">Normal</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : inspectorTab === "usb" ? (
                <table className="w-full text-left">
                  <thead className="bg-slate-950 text-slate-400 uppercase text-[10px] sticky top-0 border-b border-slate-800">
                    <tr>
                      <th className="py-2 px-3">Timestamp</th>
                      <th className="py-2 px-3">Device Name</th>
                      <th className="py-2 px-3">Type</th>
                      <th className="py-2 px-3">VID / PID</th>
                      <th className="py-2 px-3">Action</th>
                      <th className="py-2 px-3">Perimeter Policy</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/50">
                    {usbEvents.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-8 text-center text-slate-500 font-mono">
                          No USB device connections recorded on this host.
                        </td>
                      </tr>
                    ) : (
                      usbEvents.map((u) => (
                        <tr key={u.id} className={!u.is_allowed ? "bg-red-500/10" : "hover:bg-slate-800/40"}>
                          <td className="py-2 px-3 text-slate-500">{new Date(u.created_at).toLocaleTimeString()}</td>
                          <td className="py-2 px-3 text-slate-200 font-bold">{u.friendly_name || u.device_id}</td>
                          <td className="py-2 px-3 text-slate-400">{u.device_type}</td>
                          <td className="py-2 px-3 text-cyan-400">{u.vendor_id || "-"}:{u.product_id || "-"}</td>
                          <td className="py-2 px-3">{u.action}</td>
                          <td className="py-2 px-3">
                            <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                              u.is_allowed ? "bg-emerald-950 text-emerald-400" : "bg-red-950 text-red-400"
                            }`}>
                              {u.is_allowed ? "PERMITTED" : "BLOCKED"}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              ) : inspectorTab === "alerts" ? (
                <div className="space-y-3 font-sans">
                  {alerts.length === 0 ? (
                    <p className="text-slate-500 py-8 text-center">No endpoint alerts recorded for this host.</p>
                  ) : alerts.map((a) => (
                    <div key={a.id} className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <span className="text-xs font-bold text-slate-100">{a.title}</span>
                        <div className="flex items-center gap-2">
                          <span className="text-[10px] px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800/50">{a.mitre_tactic || "Detection"}</span>
                          <span className="text-[10px] px-2 py-0.5 rounded bg-red-950 text-red-400 border border-red-800/50">{a.severity}</span>
                        </div>
                      </div>
                      <p className="text-xs text-slate-300">{a.description}</p>
                      {a.evidence && <p className="text-[11px] text-slate-500 font-mono mt-1.5">{a.evidence}</p>}
                    </div>
                  ))}
                </div>
              ) : inspectorTab === "startup" ? (
                <table className="w-full text-left">
                  <thead className="bg-slate-950 text-slate-400 uppercase text-[10px] sticky top-0 border-b border-slate-800">
                    <tr>
                      <th className="py-2 px-3">Entry Name</th>
                      <th className="py-2 px-3">Registry / Location</th>
                      <th className="py-2 px-3">Command</th>
                      <th className="py-2 px-3">Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/50">
                    {startups.map((s) => (
                      <tr key={s.id} className={s.is_suspicious ? "bg-amber-500/10" : "hover:bg-slate-800/40"}>
                        <td className="py-2 px-3 text-slate-200 font-semibold">{s.name}</td>
                        <td className="py-2 px-3 text-slate-400">{s.location}</td>
                        <td className="py-2 px-3 text-slate-400 truncate max-w-xs">{s.command}</td>
                        <td className="py-2 px-3">
                          {s.is_suspicious ? (
                            <span className="text-amber-400 font-bold">SUSPICIOUS</span>
                          ) : (
                            <span className="text-emerald-400">Clean</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <table className="w-full text-left">
                  <thead className="bg-slate-950 text-slate-400 uppercase text-[10px] sticky top-0 border-b border-slate-800">
                    <tr>
                      <th className="py-2 px-3">File Path</th>
                      <th className="py-2 px-3">Baseline SHA-256</th>
                      <th className="py-2 px-3">Current SHA-256</th>
                      <th className="py-2 px-3">Integrity Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/50">
                    {fimRecords.map((f) => (
                      <tr key={f.id} className={f.status !== "Unchanged" ? "bg-red-500/10" : "hover:bg-slate-800/40"}>
                        <td className="py-2 px-3 text-slate-200">{f.file_path}</td>
                        <td className="py-2 px-3 text-slate-500">{f.baseline_sha256.slice(0, 16)}...</td>
                        <td className="py-2 px-3 text-slate-400">{f.current_sha256.slice(0, 16)}...</td>
                        <td className="py-2 px-3">
                          <span className={f.status === "Unchanged" ? "text-emerald-400" : "text-red-400 font-bold"}>
                            {f.status}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      )}

      {/* USB Perimeter Access Policy Modal */}
      {showUsbPolicyModal && (
        <div className="fixed inset-0 bg-black/75 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-slate-900 border border-cyan-500/30 rounded-xl max-w-md w-full p-5 space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <div className="flex items-center gap-2 text-cyan-400 font-bold text-sm">
                <Usb className="w-4 h-4" />
                <span>Organization USB Perimeter Policy</span>
              </div>
              <button onClick={() => setShowUsbPolicyModal(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            <p className="text-xs text-slate-400">
              Define the security posture for peripheral USB flash storage and devices connected to enterprise endpoints.
            </p>

            <div className="space-y-3 font-sans text-xs">
              <label className="block text-slate-300 font-medium">Policy Mode</label>
              <div className="space-y-2">
                {[
                  { mode: "ALLOW_ALL", label: "Allow All USB Devices (Audit & Log Only)", desc: "Permits all USB peripherals while recording forensic plug history." },
                  { mode: "BLOCK_STORAGE", label: "Block Mass Storage USBs", desc: "Permits input peripherals (keyboards, mice) but blocks mass storage drives." },
                  { mode: "ALLOW_AUTHORIZED_ONLY", label: "Whitelist Only (Strict)", desc: "Blocks all USB storage devices not explicitly enumerated in whitelist." }
                ].map((opt) => (
                  <label
                    key={opt.mode}
                    className={`block p-2.5 rounded-lg border cursor-pointer transition-colors ${
                      usbPolicyMode === opt.mode
                        ? "bg-cyan-950/60 border-cyan-500/60 text-white"
                        : "bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700"
                    }`}
                  >
                    <input
                      type="radio"
                      name="policy_mode"
                      value={opt.mode}
                      checked={usbPolicyMode === opt.mode}
                      onChange={(e) => setUsbPolicyMode(e.target.value)}
                      className="mr-2"
                    />
                    <span className="font-semibold text-slate-200">{opt.label}</span>
                    <p className="text-[11px] text-slate-500 mt-1 pl-5">{opt.desc}</p>
                  </label>
                ))}
              </div>

              {usbPolicyMode === "ALLOW_AUTHORIZED_ONLY" && (
                <div className="pt-2">
                  <label className="block text-slate-300 font-medium mb-1">Whitelisted Device IDs / Serials (comma separated)</label>
                  <textarea
                    rows={3}
                    value={authorizedDevicesInput}
                    onChange={(e) => setAuthorizedDevicesInput(e.target.value)}
                    placeholder="USB\VID_0781&PID_5581, 0123456789ABCDEF"
                    className="w-full bg-slate-950 border border-slate-800 rounded p-2 text-xs text-slate-200 font-mono"
                  />
                </div>
              )}
            </div>

            <div className="flex gap-2 pt-2">
              <button
                onClick={() => setShowUsbPolicyModal(false)}
                className="flex-1 px-3 py-1.5 border border-slate-700 text-slate-300 rounded text-xs hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                onClick={handleSaveUsbPolicy}
                disabled={savingPolicy}
                className="flex-1 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white font-medium rounded text-xs"
              >
                {savingPolicy ? "Saving..." : "Save Policy"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Admin Isolation Confirmation Dialog */}
      {confirmIsolate && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-slate-900 border border-amber-500/30 rounded-xl max-w-md w-full p-6 space-y-4">
            <div className="flex items-center gap-3 text-amber-400">
              <AlertTriangle className="w-6 h-6 shrink-0" />
              <h3 className="text-base font-bold text-slate-100">
                {confirmIsolate.nextState ? "Confirm Endpoint Network Isolation" : "Confirm Release from Isolation"}
              </h3>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              {confirmIsolate.nextState
                ? `Administrator approval required: Isolating '${confirmIsolate.endpoint.hostname}' marks the workstation for containment so outbound non-management traffic is blocked on the next agent sync.`
                : `Release '${confirmIsolate.endpoint.hostname}' back to normal network connectivity?`}
            </p>
            <div className="flex gap-3 pt-2">
              <button
                onClick={() => setConfirmIsolate(null)}
                className="flex-1 px-4 py-2 border border-slate-700 text-slate-300 rounded-lg text-xs hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                onClick={executeIsolation}
                disabled={isolating}
                className={`flex-1 px-4 py-2 rounded-lg text-xs font-semibold text-white ${
                  confirmIsolate.nextState ? "bg-red-600 hover:bg-red-500" : "bg-emerald-600 hover:bg-emerald-500"
                }`}
              >
                {isolating ? "Applying..." : confirmIsolate.nextState ? "Approve & Isolate" : "Approve & Release"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Add Device / Windows Agent Enrollment Modal */}
      {showEnrollModal && (
        <div className="fixed inset-0 bg-black/75 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-slate-900 border border-cyan-500/30 rounded-xl max-w-2xl w-full p-6 shadow-2xl space-y-5 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center space-x-3">
                <div className="w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                  <Laptop className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-slate-100">Enroll Windows Endpoint</h3>
                  <p className="text-[11px] text-slate-400">Connect a real Windows workstation to CyberGuard SOC</p>
                </div>
              </div>
              <button
                onClick={() => { setShowEnrollModal(false); fetchEndpoints(); }}
                className="text-slate-400 hover:text-white px-2 py-1 text-sm font-bold"
              >
                ✕
              </button>
            </div>

            {generatingToken ? (
              <div className="py-12 text-center space-y-3">
                <div className="w-8 h-8 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin mx-auto" />
                <div className="text-xs text-slate-400">Generating cryptographic one-time enrollment token...</div>
              </div>
            ) : enrollData ? (
              <div className="space-y-4 text-xs">
                {/* Live Connection Detected Banner */}
                {newlyEnrolledHost && (
                  <div className="p-4 rounded-xl bg-emerald-950/80 border border-emerald-500 text-emerald-200 flex items-center justify-between">
                    <div className="flex items-center space-x-3">
                      <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
                      <div>
                        <div className="font-bold text-white">Enrollment Successful!</div>
                        <div>Endpoint <strong className="text-cyan-300 font-mono">{newlyEnrolledHost}</strong> connected and sending telemetry.</div>
                      </div>
                    </div>
                    <button
                      onClick={() => { setShowEnrollModal(false); fetchEndpoints(); }}
                      className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-xs font-semibold"
                    >
                      View in Fleet
                    </button>
                  </div>
                )}

                {/* Token Display */}
                <div>
                  <div className="flex items-center justify-between text-slate-400 mb-1.5 font-medium">
                    <span className="flex items-center gap-1.5">
                      <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
                      One-Time Enrollment Token (Valid for 15 minutes)
                    </span>
                    <span className="text-[10px] text-amber-400 font-mono">Single Use · SHA-256 Hashed</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      readOnly
                      value={enrollData.enrollment_token || (enrollData as any).token}
                      className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-cyan-300 font-mono text-xs select-all focus:outline-none"
                    />
                    <button
                      onClick={() => handleCopy(enrollData.enrollment_token || (enrollData as any).token, "token")}
                      className="flex items-center space-x-1 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium transition-colors"
                    >
                      {copiedToken ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedToken ? "Copied" : "Copy"}</span>
                    </button>
                  </div>
                </div>

                {/* Automated PowerShell Command */}
                <div>
                  <div className="flex items-center justify-between text-slate-400 mb-1.5 font-medium">
                    <span>Automated Deployment (Run in Administrator PowerShell)</span>
                    <span className="text-[10px] text-slate-500 font-mono">PowerShell 5.1+ / 7+</span>
                  </div>
                  <div className="relative">
                    <textarea
                      readOnly
                      rows={3}
                      value={enrollData.install_command}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 text-emerald-400 font-mono text-[11px] select-all focus:outline-none"
                    />
                    <button
                      onClick={() => handleCopy(enrollData.install_command, "command")}
                      className="absolute top-2 right-2 flex items-center space-x-1 px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded text-[11px] font-medium transition-colors"
                    >
                      {copiedCommand ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedCommand ? "Copied Command" : "Copy Command"}</span>
                    </button>
                  </div>
                </div>

                {/* Step-by-Step Instructions */}
                <div className="p-3.5 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2">
                  <div className="text-[11px] font-semibold text-slate-300 uppercase tracking-wider">Installation Instructions:</div>
                  <ol className="list-decimal list-inside space-y-1 text-slate-400 text-[11px] leading-relaxed">
                    <li>Open <strong>Windows PowerShell</strong> as Administrator on target workstation.</li>
                    <li>Paste the copyable command above and press Enter.</li>
                    <li>The installer downloads <code className="text-cyan-300">agent.py</code>, pairs using the enrollment token, and registers hardware GUID.</li>
                    <li>Agent registers persistent Windows Scheduled Task <code className="text-cyan-300">CyberGuardEndpointAgent</code> to start on boot.</li>
                  </ol>
                </div>

                {/* Direct Download Option */}
                <div className="flex items-center justify-between pt-2 border-t border-slate-800">
                  <a
                    href="/api/v1/endpoints/agent/download"
                    download="agent.py"
                    className="inline-flex items-center space-x-1.5 text-xs text-cyan-400 hover:text-cyan-300 font-medium"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download agent.py directly</span>
                  </a>
                  {!newlyEnrolledHost && (
                    <div className="flex items-center space-x-2 text-[11px] text-slate-400 font-mono">
                      <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
                      <span>Listening for agent connection...</span>
                    </div>
                  )}
                </div>
              </div>
            ) : null}

            <div className="flex justify-end pt-3 border-t border-slate-800">
              <button
                onClick={() => { setShowEnrollModal(false); fetchEndpoints(); }}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-semibold"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
