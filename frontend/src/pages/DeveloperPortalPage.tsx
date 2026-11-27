import React, { useState, useEffect } from "react";
import {
  Key, Webhook as WebhookIcon, Terminal, Activity, Plus, Copy, Check,
  Trash2, Send, RefreshCw, AlertCircle, Shield, CheckCircle2, Lock,
  ExternalLink, Layers, Code2
} from "lucide-react";
import { api, getApiBase } from "../services/api";

interface ApiKeyItem {
  id: number;
  name: string;
  key_prefix: string;
  scopes: string[];
  rate_limit_per_minute: number;
  is_active: boolean;
  last_used_at: string | null;
  expires_at: string | null;
  created_at: string | null;
}

interface WebhookItem {
  id: number;
  name: string;
  target_url: string;
  subscribed_events: string[];
  is_active: boolean;
  failure_count: number;
  last_triggered_at: string | null;
  created_at: string | null;
  secret_preview: string;
}

interface UsageStats {
  calls_last_24h: number;
  calls_last_7d: number;
  avg_latency_ms: number;
  active_api_keys: number;
  rate_limit_policy: string;
}

interface ApiLogItem {
  id: number;
  api_key_id: number;
  endpoint: string;
  method: string;
  status_code: number;
  ip_address: string;
  response_time_ms: number;
  timestamp: string;
}

export const DeveloperPortalPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<"keys" | "webhooks" | "docs" | "logs">("keys");
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [webhooks, setWebhooks] = useState<WebhookItem[]>([]);
  const [usageStats, setUsageStats] = useState<UsageStats | null>(null);
  const [apiLogs, setApiLogs] = useState<ApiLogItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Key creation state
  const [showKeyModal, setShowKeyModal] = useState(false);
  const [newKeyName, setNewKeyName] = useState("");
  const [newKeyScopes, setNewKeyScopes] = useState<string[]>([
    "read:overview",
    "read:devices",
    "read:incidents"
  ]);
  const [newKeyRateLimit, setNewKeyRateLimit] = useState(120);
  const [createdRawKey, setCreatedRawKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);

  // Webhook creation state
  const [showWebhookModal, setShowWebhookModal] = useState(false);
  const [newWebhookName, setNewWebhookName] = useState("");
  const [newWebhookUrl, setNewWebhookUrl] = useState("");
  const [newWebhookEvents, setNewWebhookEvents] = useState<string[]>([
    "device.registered",
    "device.online",
    "incident.created",
    "threat.detected"
  ]);
  const [createdWebhookSecret, setCreatedWebhookSecret] = useState<string | null>(null);

  // Testing webhook state
  const [testingId, setTestingId] = useState<number | null>(null);
  const [testResult, setTestResult] = useState<any | null>(null);

  // Active doc snippet language
  const [docLang, setDocLang] = useState<"python" | "curl" | "js">("curl");

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [keysRes, whRes, statsRes, logsRes] = await Promise.all([
        api.listApiKeys().catch(() => []),
        api.listWebhooks().catch(() => []),
        api.getApiUsageStats().catch(() => null),
        api.getApiUsageLogs(30).catch(() => [])
      ]);
      setKeys(keysRes);
      setWebhooks(whRes);
      setUsageStats(statsRes);
      setApiLogs(logsRes);
    } catch (err: any) {
      setError(err?.message || "Failed to load developer portal telemetry");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newKeyName.trim()) return;
    try {
      const res = await api.createApiKey({
        name: newKeyName.trim(),
        scopes: newKeyScopes,
        rate_limit_per_minute: Number(newKeyRateLimit)
      });
      setCreatedRawKey(res.api_key);
      setNewKeyName("");
      loadData();
    } catch (err: any) {
      alert(err.message || "Failed to generate key");
    }
  };

  const handleRevokeKey = async (keyId: number) => {
    if (!confirm("Are you sure you want to revoke this API key? All applications using it will be blocked immediately.")) return;
    try {
      await api.revokeApiKey(keyId);
      loadData();
    } catch (err: any) {
      alert(err.message || "Failed to revoke key");
    }
  };

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newWebhookName.trim() || !newWebhookUrl.trim()) return;
    try {
      const res = await api.createWebhook({
        name: newWebhookName.trim(),
        target_url: newWebhookUrl.trim(),
        subscribed_events: newWebhookEvents
      });
      setCreatedWebhookSecret(res.secret);
      setNewWebhookName("");
      setNewWebhookUrl("");
      loadData();
    } catch (err: any) {
      alert(err.message || "Failed to register webhook");
    }
  };

  const handleDeleteWebhook = async (id: number) => {
    if (!confirm("Delete this webhook subscription?")) return;
    try {
      await api.deleteWebhook(id);
      loadData();
    } catch (err: any) {
      alert(err.message || "Failed to delete webhook");
    }
  };

  const handleTestWebhook = async (id: number) => {
    setTestingId(id);
    setTestResult(null);
    try {
      const res = await api.testWebhook(id);
      setTestResult(res);
    } catch (err: any) {
      setTestResult({ status: "failed", error: err.message });
    } finally {
      setTestingId(null);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 2000);
  };

  const availableScopes = [
    { id: "read:overview", label: "read:overview", desc: "Read SOC status and platform metrics" },
    { id: "read:devices", label: "read:devices", desc: "Read connected endpoints and telemetry" },
    { id: "read:incidents", label: "read:incidents", desc: "Read SOC security incident details" },
    { id: "read:events", label: "read:events", desc: "Read alert telemetry and detection events" },
    { id: "read:threat_intel", label: "read:threat_intel", desc: "Read global threat feeds & CVEs" },
    { id: "read:reports", label: "read:reports", desc: "Read compliance and security reports" },
  ];

  const availableEvents = [
    "device.registered",
    "device.online",
    "device.offline",
    "incident.created",
    "threat.detected",
    "incident.resolved",
    "agent.revoked",
  ];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-cyan-500/10 rounded-lg border border-cyan-500/20 text-cyan-400">
              <Code2 className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white tracking-wide">Developer Portal & External APIs</h1>
              <p className="text-xs text-slate-400 font-mono mt-0.5">
                Programmatic REST APIs, Webhook Delivery, and Cryptographic Authentication
              </p>
            </div>
          </div>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={loadData}
            disabled={loading}
            className="flex items-center space-x-2 px-3 py-1.5 bg-slate-900 border border-slate-700 hover:border-slate-600 rounded text-xs text-slate-300 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin text-cyan-400" : ""}`} />
            <span>Refresh</span>
          </button>
          {activeTab === "keys" && (
            <button
              onClick={() => { setShowKeyModal(true); setCreatedRawKey(null); }}
              className="flex items-center space-x-2 px-3.5 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white font-medium rounded text-xs transition shadow-lg shadow-cyan-600/20"
            >
              <Plus className="w-4 h-4" />
              <span>Create API Key</span>
            </button>
          )}
          {activeTab === "webhooks" && (
            <button
              onClick={() => { setShowWebhookModal(true); setCreatedWebhookSecret(null); }}
              className="flex items-center space-x-2 px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white font-medium rounded text-xs transition shadow-lg shadow-blue-600/20"
            >
              <Plus className="w-4 h-4" />
              <span>Register Webhook</span>
            </button>
          )}
        </div>
      </div>

      {/* Telemetry Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-mono">ACTIVE API KEYS</span>
            <Key className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold text-white font-mono">{usageStats?.active_api_keys ?? keys.length}</div>
          <p className="text-[11px] text-slate-500 mt-1 font-mono">Scoped HMAC tokens</p>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-mono">24H API CALLS</span>
            <Activity className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-emerald-400 font-mono">{usageStats?.calls_last_24h ?? 0}</div>
          <p className="text-[11px] text-slate-500 mt-1 font-mono">7-day: {usageStats?.calls_last_7d ?? 0} calls</p>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-mono">AVG API LATENCY</span>
            <Terminal className="w-4 h-4 text-blue-400" />
          </div>
          <div className="text-2xl font-bold text-white font-mono">{usageStats?.avg_latency_ms ?? 0} <span className="text-xs text-slate-400 font-normal">ms</span></div>
          <p className="text-[11px] text-slate-500 mt-1 font-mono">Sub-100ms response goal</p>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-mono">ACTIVE WEBHOOKS</span>
            <WebhookIcon className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="text-2xl font-bold text-white font-mono">{webhooks.filter(w => w.is_active).length}</div>
          <p className="text-[11px] text-slate-500 mt-1 font-mono">HMAC-SHA256 verified</p>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="flex border-b border-slate-800 text-xs font-mono">
        <button
          onClick={() => setActiveTab("keys")}
          className={`px-4 py-2.5 border-b-2 flex items-center space-x-2 transition ${
            activeTab === "keys"
              ? "border-cyan-400 text-cyan-400 bg-cyan-950/20 font-semibold"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Key className="w-3.5 h-3.5" />
          <span>API Keys ({keys.length})</span>
        </button>

        <button
          onClick={() => setActiveTab("webhooks")}
          className={`px-4 py-2.5 border-b-2 flex items-center space-x-2 transition ${
            activeTab === "webhooks"
              ? "border-cyan-400 text-cyan-400 bg-cyan-950/20 font-semibold"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <WebhookIcon className="w-3.5 h-3.5" />
          <span>Webhooks Engine ({webhooks.length})</span>
        </button>

        <button
          onClick={() => setActiveTab("docs")}
          className={`px-4 py-2.5 border-b-2 flex items-center space-x-2 transition ${
            activeTab === "docs"
              ? "border-cyan-400 text-cyan-400 bg-cyan-950/20 font-semibold"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Terminal className="w-3.5 h-3.5" />
          <span>Interactive Documentation</span>
        </button>

        <button
          onClick={() => setActiveTab("logs")}
          className={`px-4 py-2.5 border-b-2 flex items-center space-x-2 transition ${
            activeTab === "logs"
              ? "border-cyan-400 text-cyan-400 bg-cyan-950/20 font-semibold"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Activity className="w-3.5 h-3.5" />
          <span>Request Logs ({apiLogs.length})</span>
        </button>
      </div>

      {/* TAB 1: API KEYS */}
      {activeTab === "keys" && (
        <div className="space-y-4">
          <div className="bg-slate-900/60 border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-4 py-3 bg-slate-950/50 border-b border-slate-800 flex items-center justify-between">
              <span className="text-xs font-mono text-slate-400 uppercase tracking-wider">Configured Live API Keys</span>
              <span className="text-[11px] text-slate-500 font-mono">Authentication: Authorization: Bearer cg_live_...</span>
            </div>

            {keys.length === 0 ? (
              <div className="p-8 text-center text-slate-500 font-mono text-xs">
                No active API keys found. Click "Create API Key" to enable external platform integration.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-slate-950/80 text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="px-4 py-3">NAME & PREFIX</th>
                      <th className="px-4 py-3">ALLOWED SCOPES</th>
                      <th className="px-4 py-3">RATE LIMIT</th>
                      <th className="px-4 py-3">LAST USED</th>
                      <th className="px-4 py-3">STATUS</th>
                      <th className="px-4 py-3 text-right">ACTION</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 text-slate-300">
                    {keys.map((k) => (
                      <tr key={k.id} className="hover:bg-slate-850/40 transition">
                        <td className="px-4 py-3.5">
                          <div className="font-semibold text-white">{k.name}</div>
                          <div className="text-[11px] text-cyan-400 font-mono">{k.key_prefix}</div>
                        </td>
                        <td className="px-4 py-3.5">
                          <div className="flex flex-wrap gap-1 max-w-xs">
                            {k.scopes.map((s) => (
                              <span key={s} className="px-1.5 py-0.5 bg-slate-800 border border-slate-700 rounded text-[10px] text-cyan-300">
                                {s}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td className="px-4 py-3.5 text-slate-300">
                          {k.rate_limit_per_minute} req/min
                        </td>
                        <td className="px-4 py-3.5 text-slate-400 text-[11px]">
                          {k.last_used_at ? new Date(k.last_used_at).toLocaleString() : "Never"}
                        </td>
                        <td className="px-4 py-3.5">
                          {k.is_active ? (
                            <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                              ACTIVE
                            </span>
                          ) : (
                            <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-semibold bg-rose-500/10 text-rose-400 border border-rose-500/20">
                              REVOKED
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3.5 text-right">
                          {k.is_active && (
                            <button
                              onClick={() => handleRevokeKey(k.id)}
                              className="px-2.5 py-1 bg-rose-950/40 hover:bg-rose-900/60 border border-rose-800/80 text-rose-300 hover:text-white rounded text-[11px] transition"
                            >
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: WEBHOOKS ENGINE */}
      {activeTab === "webhooks" && (
        <div className="space-y-4">
          <div className="bg-slate-900/60 border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-4 py-3 bg-slate-950/50 border-b border-slate-800 flex items-center justify-between">
              <span className="text-xs font-mono text-slate-400 uppercase tracking-wider">Real-Time Outbound Webhook Subscriptions</span>
              <span className="text-[11px] text-slate-500 font-mono">Signatures: X-CyberGuard-Signature: sha256=...</span>
            </div>

            {testResult && (
              <div className="p-3.5 bg-slate-950 border-b border-slate-800 flex items-center justify-between text-xs font-mono">
                <div className="flex items-center space-x-2">
                  <CheckCircle2 className="w-4 h-4 text-cyan-400" />
                  <span className="text-slate-300">Test Ping Dispatched:</span>
                  <span className={testResult.status === "success" ? "text-emerald-400" : "text-amber-400"}>
                    {testResult.status === "success" ? "HTTP 200 OK (Delivered)" : "Failed or Target Unreachable"}
                  </span>
                </div>
                <button onClick={() => setTestResult(null)} className="text-slate-500 hover:text-slate-300">Dismiss</button>
              </div>
            )}

            {webhooks.length === 0 ? (
              <div className="p-8 text-center text-slate-500 font-mono text-xs">
                No outbound webhooks registered. Click "Register Webhook" to receive automated security alerts.
              </div>
            ) : (
              <div className="divide-y divide-slate-800/60">
                {webhooks.map((w) => (
                  <div key={w.id} className="p-4 hover:bg-slate-850/40 transition flex flex-col md:flex-row md:items-center justify-between gap-4">
                    <div className="space-y-1.5 flex-1">
                      <div className="flex items-center space-x-2.5">
                        <span className="font-semibold text-white text-sm">{w.name}</span>
                        <span className="text-[11px] px-1.5 py-0.5 bg-slate-800 text-slate-400 rounded font-mono">
                          {w.secret_preview}
                        </span>
                        {w.failure_count > 0 && (
                          <span className="text-[10px] px-1.5 py-0.5 bg-amber-500/10 text-amber-400 border border-amber-500/20 rounded font-mono">
                            {w.failure_count} delivery fails
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-cyan-400 font-mono break-all">{w.target_url}</div>
                      <div className="flex flex-wrap gap-1 pt-1">
                        {w.subscribed_events.map((ev) => (
                          <span key={ev} className="px-1.5 py-0.5 bg-slate-800/80 border border-slate-700/80 rounded text-[10px] text-slate-300 font-mono">
                            {ev}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div className="flex items-center space-x-2 self-end md:self-center">
                      <button
                        onClick={() => handleTestWebhook(w.id)}
                        disabled={testingId === w.id}
                        className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-600 rounded text-xs text-slate-200 transition font-mono"
                      >
                        <Send className={`w-3.5 h-3.5 ${testingId === w.id ? "animate-pulse text-cyan-400" : ""}`} />
                        <span>{testingId === w.id ? "Pinging..." : "Test Ping"}</span>
                      </button>
                      <button
                        onClick={() => handleDeleteWebhook(w.id)}
                        className="p-1.5 bg-rose-950/40 hover:bg-rose-900 border border-rose-800 text-rose-300 hover:text-white rounded transition"
                        title="Delete Webhook"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: INTERACTIVE DOCUMENTATION */}
      {activeTab === "docs" && (
        <div className="space-y-6">
          <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-bold text-white">Public REST API Reference</h2>
                <p className="text-xs text-slate-400 font-mono mt-1">
                  Authenticate all requests with HTTP Bearer token in the Authorization header.
                </p>
              </div>

              {/* Language switcher */}
              <div className="flex bg-slate-950 border border-slate-800 rounded p-0.5 text-xs font-mono">
                <button
                  onClick={() => setDocLang("curl")}
                  className={`px-3 py-1 rounded transition ${docLang === "curl" ? "bg-cyan-600 text-white" : "text-slate-400 hover:text-slate-200"}`}
                >
                  cURL
                </button>
                <button
                  onClick={() => setDocLang("python")}
                  className={`px-3 py-1 rounded transition ${docLang === "python" ? "bg-cyan-600 text-white" : "text-slate-400 hover:text-slate-200"}`}
                >
                  Python
                </button>
                <button
                  onClick={() => setDocLang("js")}
                  className={`px-3 py-1 rounded transition ${docLang === "js" ? "bg-cyan-600 text-white" : "text-slate-400 hover:text-slate-200"}`}
                >
                  JavaScript
                </button>
              </div>
            </div>

            {/* Quickstart Code Example */}
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 font-mono text-xs text-slate-300 overflow-x-auto">
              {docLang === "curl" && (
                <pre>{`# 1. Fetch connected endpoint telemetry
curl -X GET "${window.location.origin}/api/v1/public/device-status" \\
  -H "Authorization: Bearer cg_live_YOUR_API_KEY_HERE"

# 2. Query SOC security incidents
curl -X GET "${window.location.origin}/api/v1/public/incidents?status=OPEN" \\
  -H "Authorization: Bearer cg_live_YOUR_API_KEY_HERE"`}</pre>
              )}
              {docLang === "python" && (
                <pre>{`import requests

API_KEY = "cg_live_YOUR_API_KEY_HERE"
BASE_URL = "${window.location.origin}/api/v1/public"

headers = {
    "Authorization": f"Bearer {API_KEY}",
    "Accept": "application/json"
}

# Fetch endpoint health
resp = requests.get(f"{BASE_URL}/device-status", headers=headers)
devices = resp.json()
print(f"Monitored Devices: {devices['count']}")`}</pre>
              )}
              {docLang === "js" && (
                <pre>{`const API_KEY = "cg_live_YOUR_API_KEY_HERE";
const BASE_URL = "${window.location.origin}/api/v1/public";

async function fetchSocOverview() {
  const res = await fetch(\`\${BASE_URL}/overview\`, {
    headers: { "Authorization": \`Bearer \${API_KEY}\` }
  });
  const data = await res.json();
  console.log("SOC Overview:", data.metrics);
}`}</pre>
              )}
            </div>
          </div>

          {/* Endpoints Table */}
          <div className="bg-slate-900/60 border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-4 py-3 bg-slate-950/50 border-b border-slate-800">
              <span className="text-xs font-mono text-slate-400 uppercase tracking-wider">Available Public Endpoints</span>
            </div>
            <div className="divide-y divide-slate-800/60 text-xs font-mono">
              {[
                { method: "GET", path: "/api/v1/public/overview", scope: "read:overview", desc: "Overall security status, workstation count, and open alerts." },
                { method: "GET", path: "/api/v1/public/device-status", scope: "read:devices", desc: "List registered Windows endpoints, last seen, firewall, and defender status." },
                { method: "GET", path: "/api/v1/public/incidents", scope: "read:incidents", desc: "List active and historical security incidents across the SOC." },
                { method: "GET", path: "/api/v1/public/events", scope: "read:events", desc: "Security detection telemetry, EDR process alerts, and suspicious events." },
                { method: "GET", path: "/api/v1/public/threat-intel", scope: "read:threat_intel", desc: "Threat intelligence indicators, IOCs, and active CVE feeds." },
                { method: "GET", path: "/api/v1/public/reports", scope: "read:reports", desc: "Security compliance posture summary (NIST, CIS, ISO 27001)." },
                { method: "GET", path: "/api/v1/public/org-stats", scope: "read:overview", desc: "Organization details, licensing tier, and rate limit quotas." },
              ].map((ep) => (
                <div key={ep.path} className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-2 hover:bg-slate-850/40">
                  <div className="flex items-center space-x-3">
                    <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-bold text-[11px]">
                      {ep.method}
                    </span>
                    <span className="text-white font-semibold">{ep.path}</span>
                  </div>
                  <div className="flex items-center space-x-4">
                    <span className="text-slate-400">{ep.desc}</span>
                    <span className="px-1.5 py-0.5 bg-slate-800 border border-slate-700 text-cyan-300 rounded text-[10px]">
                      {ep.scope}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: API REQUEST LOGS */}
      {activeTab === "logs" && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-4 py-3 bg-slate-950/50 border-b border-slate-800 flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400 uppercase tracking-wider">Live API Request Audit Trail</span>
            <span className="text-[11px] text-slate-500 font-mono">Showing {apiLogs.length} recent requests</span>
          </div>

          {apiLogs.length === 0 ? (
            <div className="p-8 text-center text-slate-500 font-mono text-xs">
              No developer API requests recorded yet. Once external tools call the API, request logs will appear here.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-950/80 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-4 py-3">TIMESTAMP</th>
                    <th className="px-4 py-3">METHOD</th>
                    <th className="px-4 py-3">ENDPOINT</th>
                    <th className="px-4 py-3">STATUS</th>
                    <th className="px-4 py-3">IP ADDRESS</th>
                    <th className="px-4 py-3 text-right">LATENCY</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-slate-300">
                  {apiLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-850/40">
                      <td className="px-4 py-3 text-slate-400 text-[11px]">
                        {new Date(log.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="px-4 py-3">
                        <span className="text-cyan-400 font-bold">{log.method}</span>
                      </td>
                      <td className="px-4 py-3 text-white">{log.endpoint}</td>
                      <td className="px-4 py-3">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          log.status_code >= 200 && log.status_code < 300
                            ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                            : "bg-rose-500/10 text-rose-400 border border-rose-500/20"
                        }`}>
                          {log.status_code}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-slate-400">{log.ip_address}</td>
                      <td className="px-4 py-3 text-right text-slate-300 font-mono">
                        {log.response_time_ms} ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* MODAL: CREATE API KEY */}
      {showKeyModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-lg w-full p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white font-mono flex items-center space-x-2">
                <Key className="w-4 h-4 text-cyan-400" />
                <span>GENERATE EXTERNAL API KEY</span>
              </h3>
              <button onClick={() => setShowKeyModal(false)} className="text-slate-400 hover:text-white text-xs font-mono">✕</button>
            </div>

            {createdRawKey ? (
              <div className="space-y-4">
                <div className="p-3 bg-emerald-950/40 border border-emerald-700/60 rounded-lg text-emerald-300 text-xs font-mono flex items-center space-x-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
                  <span>API Key generated successfully!</span>
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs text-slate-400 font-mono">Your Secret Key (Copy now; it won't be shown again):</label>
                  <div className="flex items-center space-x-2">
                    <input
                      type="text"
                      readOnly
                      value={createdRawKey}
                      className="w-full bg-slate-950 border border-cyan-500/50 rounded px-3 py-2 text-cyan-300 font-mono text-xs select-all"
                    />
                    <button
                      onClick={() => copyToClipboard(createdRawKey)}
                      className="px-3 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs flex items-center space-x-1 transition font-mono shrink-0"
                    >
                      {copiedKey ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedKey ? "Copied" : "Copy"}</span>
                    </button>
                  </div>
                </div>
                <button
                  onClick={() => { setShowKeyModal(false); setCreatedRawKey(null); }}
                  className="w-full py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-xs font-mono transition"
                >
                  Done
                </button>
              </div>
            ) : (
              <form onSubmit={handleCreateKey} className="space-y-4 text-xs font-mono">
                <div>
                  <label className="text-slate-300 block mb-1">Key Description / Client Name *</label>
                  <input
                    type="text"
                    required
                    placeholder="e.g., SIEM-Integration-Worker"
                    value={newKeyName}
                    onChange={(e) => setNewKeyName(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-2 text-white placeholder-slate-600 focus:border-cyan-500 outline-none"
                  />
                </div>

                <div>
                  <label className="text-slate-300 block mb-1">Rate Limit (Requests per minute)</label>
                  <input
                    type="number"
                    min={10}
                    max={1000}
                    value={newKeyRateLimit}
                    onChange={(e) => setNewKeyRateLimit(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-2 text-white outline-none"
                  />
                </div>

                <div>
                  <label className="text-slate-300 block mb-2">Scoped Permissions *</label>
                  <div className="space-y-1.5 max-h-48 overflow-y-auto pr-1">
                    {availableScopes.map((s) => (
                      <label key={s.id} className="flex items-start space-x-2 text-slate-300 cursor-pointer p-1.5 rounded hover:bg-slate-800/40">
                        <input
                          type="checkbox"
                          checked={newKeyScopes.includes(s.id)}
                          onChange={(e) => {
                            if (e.target.checked) setNewKeyScopes([...newKeyScopes, s.id]);
                            else setNewKeyScopes(newKeyScopes.filter((x) => x !== s.id));
                          }}
                          className="mt-0.5 rounded bg-slate-950 border-slate-700 text-cyan-500 focus:ring-0"
                        />
                        <div>
                          <div className="font-semibold text-white">{s.label}</div>
                          <div className="text-[10px] text-slate-500">{s.desc}</div>
                        </div>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="flex items-center justify-end space-x-2 pt-2 border-t border-slate-800">
                  <button
                    type="button"
                    onClick={() => setShowKeyModal(false)}
                    className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded transition"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white font-semibold rounded transition shadow-lg shadow-cyan-600/20"
                  >
                    Generate Key
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* MODAL: REGISTER WEBHOOK */}
      {showWebhookModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-lg w-full p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white font-mono flex items-center space-x-2">
                <WebhookIcon className="w-4 h-4 text-blue-400" />
                <span>REGISTER OUTBOUND WEBHOOK</span>
              </h3>
              <button onClick={() => setShowWebhookModal(false)} className="text-slate-400 hover:text-white text-xs font-mono">✕</button>
            </div>

            {createdWebhookSecret ? (
              <div className="space-y-4 text-xs font-mono">
                <div className="p-3 bg-emerald-950/40 border border-emerald-700/60 rounded-lg text-emerald-300 flex items-center space-x-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
                  <span>Webhook registered! Save your HMAC verification secret:</span>
                </div>
                <div className="space-y-1.5">
                  <div className="flex items-center space-x-2">
                    <input
                      type="text"
                      readOnly
                      value={createdWebhookSecret}
                      className="w-full bg-slate-950 border border-blue-500/50 rounded px-3 py-2 text-blue-300 select-all"
                    />
                    <button
                      onClick={() => copyToClipboard(createdWebhookSecret)}
                      className="px-3 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded shrink-0"
                    >
                      {copiedKey ? "Copied" : "Copy"}
                    </button>
                  </div>
                </div>
                <button
                  onClick={() => { setShowWebhookModal(false); setCreatedWebhookSecret(null); }}
                  className="w-full py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded transition"
                >
                  Done
                </button>
              </div>
            ) : (
              <form onSubmit={handleCreateWebhook} className="space-y-4 text-xs font-mono">
                <div>
                  <label className="text-slate-300 block mb-1">Webhook Name *</label>
                  <input
                    type="text"
                    required
                    placeholder="e.g., Slack Alert Dispatcher / SOC Discord"
                    value={newWebhookName}
                    onChange={(e) => setNewWebhookName(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-2 text-white outline-none"
                  />
                </div>

                <div>
                  <label className="text-slate-300 block mb-1">Target Endpoint URL (HTTPS recommended) *</label>
                  <input
                    type="url"
                    required
                    placeholder="https://your-domain.com/api/cyberguard-webhook"
                    value={newWebhookUrl}
                    onChange={(e) => setNewWebhookUrl(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-2 text-white outline-none"
                  />
                </div>

                <div>
                  <label className="text-slate-300 block mb-2">Subscribed Event Triggers *</label>
                  <div className="grid grid-cols-2 gap-2">
                    {availableEvents.map((ev) => (
                      <label key={ev} className="flex items-center space-x-2 text-slate-300 cursor-pointer p-1 rounded hover:bg-slate-800/40">
                        <input
                          type="checkbox"
                          checked={newWebhookEvents.includes(ev)}
                          onChange={(e) => {
                            if (e.target.checked) setNewWebhookEvents([...newWebhookEvents, ev]);
                            else setNewWebhookEvents(newWebhookEvents.filter((x) => x !== ev));
                          }}
                          className="rounded bg-slate-950 border-slate-700 text-blue-500 focus:ring-0"
                        />
                        <span className="text-[11px]">{ev}</span>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="flex items-center justify-end space-x-2 pt-2 border-t border-slate-800">
                  <button
                    type="button"
                    onClick={() => setShowWebhookModal(false)}
                    className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded transition"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white font-semibold rounded transition shadow-lg shadow-blue-600/20"
                  >
                    Register Webhook
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
