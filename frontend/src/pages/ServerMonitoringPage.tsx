import React, { useState, useEffect } from "react";
import {
  Activity, Server, Database, HardDrive, Cpu, RefreshCw,
  CheckCircle2, AlertTriangle, XCircle, Clock, ShieldCheck,
  Archive, RotateCcw, AlertOctagon, Terminal
} from "lucide-react";
import { api } from "../services/api";

export const ServerMonitoringPage: React.FC = () => {
  const [metrics, setMetrics] = useState<any>(null);
  const [backups, setBackups] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [message, setMessage] = useState<{ type: "success" | "error"; text: string } | null>(null);

  const fetchTelemetry = async () => {
    try {
      const data = await api.getServerMonitoring();
      setMetrics(data);
      const bks = await api.listBackups();
      setBackups(bks);
    } catch (err: any) {
      console.error("Telemetry fetch error:", err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchTelemetry();
    let interval: any = null;
    if (autoRefresh) {
      interval = setInterval(fetchTelemetry, 5000);
    }
    return () => {
      if (interval) clearInterval(interval);
    };
  }, [autoRefresh]);

  const handleCreateBackup = async () => {
    setActionLoading(true);
    setMessage(null);
    try {
      const res = await api.createBackup();
      setMessage({ type: "success", text: `Database backup created: ${res.filename} (${res.size_bytes} bytes).` });
      await fetchTelemetry();
    } catch (e: any) {
      setMessage({ type: "error", text: e.message || "Backup failed" });
    } finally {
      setActionLoading(false);
    }
  };

  const handleVerifyBackup = async (id: number) => {
    setActionLoading(true);
    setMessage(null);
    try {
      const res = await api.verifyBackup(id);
      setMessage({ type: "success", text: `SHA256 verified for ${res.filename}. Hash: ${res.computed_hash.substring(0, 16)}...` });
      await fetchTelemetry();
    } catch (e: any) {
      setMessage({ type: "error", text: e.message || "Verification failed" });
    } finally {
      setActionLoading(false);
    }
  };

  const handleRestoreBackup = async (id: number, filename: string) => {
    if (!window.confirm(`CAUTION: Are you sure you want to restore database from backup "${filename}"? Current data will be replaced.`)) {
      return;
    }
    setActionLoading(true);
    setMessage(null);
    try {
      const res = await api.restoreBackup(id);
      setMessage({ type: "success", text: res.message || "Restoration completed." });
      await fetchTelemetry();
    } catch (e: any) {
      setMessage({ type: "error", text: e.message || "Restoration failed" });
    } finally {
      setActionLoading(false);
    }
  };

  if (loading && !metrics) {
    return (
      <div className="flex items-center justify-center p-12 text-cyan-400 font-mono text-sm space-x-3">
        <div className="w-5 h-5 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin"></div>
        <span>CONNECTING TO INFRASTRUCTURE TELEMETRY SENSORS...</span>
      </div>
    );
  }

  const hw = metrics?.hardware || {};
  const db = metrics?.database || {};
  const redis = metrics?.redis || {};
  const workers = metrics?.workers || {};
  const lastBackup = metrics?.last_backup;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-slate-800 gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
            <Server className="w-6 h-6 text-cyan-400" />
            <span>Infrastructure & Server Monitoring</span>
            <span className={`text-[10px] px-2 py-0.5 rounded font-mono border ${
              metrics?.status === "HEALTHY"
                ? "bg-emerald-950 text-emerald-400 border-emerald-800/50"
                : "bg-amber-950 text-amber-400 border-amber-800/50"
            }`}>
              {metrics?.status || "STANDBY"}
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Real-time telemetry: CPU, RAM, Disk, PostgreSQL connection pools, Redis cache latency, ARQ task queues, and automated disaster recovery.
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={() => setAutoRefresh(!autoRefresh)}
            className={`px-3 py-1.5 rounded-lg text-xs font-mono border transition-all ${
              autoRefresh
                ? "bg-cyan-950 text-cyan-300 border-cyan-700/60"
                : "bg-slate-900 text-slate-400 border-slate-800"
            }`}
          >
            Auto-Refresh: {autoRefresh ? "5s" : "OFF"}
          </button>
          <button
            onClick={fetchTelemetry}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
            <span>Poll Now</span>
          </button>
        </div>
      </div>

      {/* Banner Messages */}
      {message && (
        <div className={`p-4 rounded-xl border text-xs font-mono flex items-center justify-between ${
          message.type === "success"
            ? "bg-emerald-950/60 border-emerald-800/80 text-emerald-200"
            : "bg-red-950/60 border-red-800/80 text-red-200"
        }`}>
          <span>{message.text}</span>
          <button onClick={() => setMessage(null)} className="text-slate-400 hover:text-slate-200 ml-4 font-bold">×</button>
        </div>
      )}

      {/* Core Telemetry Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* CPU Gauge */}
        <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span className="flex items-center space-x-1.5 font-semibold text-slate-200">
              <Cpu className="w-4 h-4 text-cyan-400" />
              <span>CPU Utilization</span>
            </span>
            <span className="font-mono text-cyan-400 font-bold">{hw.cpu?.percent ?? 0}%</span>
          </div>
          <div className="w-full bg-slate-950 rounded-full h-2 overflow-hidden border border-slate-800 mb-2">
            <div
              className={`h-full transition-all duration-500 ${
                (hw.cpu?.percent ?? 0) > 85 ? "bg-red-500" : (hw.cpu?.percent ?? 0) > 60 ? "bg-amber-500" : "bg-cyan-500"
              }`}
              style={{ width: `${Math.min(100, Math.max(2, hw.cpu?.percent ?? 0))}%` }}
            />
          </div>
          <div className="text-[10px] text-slate-500 font-mono flex justify-between">
            <span>{hw.cpu?.cores ?? 1} Physical/Logical Cores</span>
            <span>PID: {hw.process?.pid ?? "N/A"}</span>
          </div>
        </div>

        {/* RAM Gauge */}
        <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span className="flex items-center space-x-1.5 font-semibold text-slate-200">
              <Activity className="w-4 h-4 text-blue-400" />
              <span>Memory (RAM)</span>
            </span>
            <span className="font-mono text-blue-400 font-bold">{hw.memory?.percent ?? 0}%</span>
          </div>
          <div className="w-full bg-slate-950 rounded-full h-2 overflow-hidden border border-slate-800 mb-2">
            <div
              className={`h-full transition-all duration-500 ${
                (hw.memory?.percent ?? 0) > 85 ? "bg-red-500" : "bg-blue-500"
              }`}
              style={{ width: `${Math.min(100, Math.max(2, hw.memory?.percent ?? 0))}%` }}
            />
          </div>
          <div className="text-[10px] text-slate-500 font-mono flex justify-between">
            <span>Used: {hw.memory?.used_mb ?? 0} MB</span>
            <span>Total: {hw.memory?.total_mb ?? 0} MB</span>
          </div>
        </div>

        {/* Disk Gauge */}
        <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span className="flex items-center space-x-1.5 font-semibold text-slate-200">
              <HardDrive className="w-4 h-4 text-indigo-400" />
              <span>Disk Volume</span>
            </span>
            <span className="font-mono text-indigo-400 font-bold">{hw.disk?.percent ?? 0}%</span>
          </div>
          <div className="w-full bg-slate-950 rounded-full h-2 overflow-hidden border border-slate-800 mb-2">
            <div
              className="h-full bg-indigo-500 transition-all duration-500"
              style={{ width: `${Math.min(100, Math.max(2, hw.disk?.percent ?? 0))}%` }}
            />
          </div>
          <div className="text-[10px] text-slate-500 font-mono flex justify-between">
            <span>Used: {hw.disk?.used_gb ?? 0} GB</span>
            <span>Free: {hw.disk?.free_gb ?? 0} GB</span>
          </div>
        </div>

        {/* Uptime & Process */}
        <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span className="flex items-center space-x-1.5 font-semibold text-slate-200">
              <Clock className="w-4 h-4 text-emerald-400" />
              <span>Service Uptime</span>
            </span>
            <span className="font-mono text-emerald-400 font-bold">
              {Math.floor((metrics?.uptime_seconds || 0) / 3600)}h {Math.floor(((metrics?.uptime_seconds || 0) % 3600) / 60)}m
            </span>
          </div>
          <div className="p-2 bg-slate-950 rounded-lg border border-slate-800/80 font-mono text-[10px] space-y-1">
            <div className="flex justify-between text-slate-400">
              <span>Memory RSS:</span>
              <span className="text-slate-200 font-semibold">{hw.process?.rss_mb ?? 0} MB</span>
            </div>
            <div className="flex justify-between text-slate-400">
              <span>Threads:</span>
              <span className="text-slate-200">{hw.process?.threads ?? 1} active</span>
            </div>
          </div>
        </div>
      </div>

      {/* Database & Redis Health Matrix */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* PostgreSQL 16 Telemetry */}
        <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div className="flex items-center space-x-2">
              <Database className="w-5 h-5 text-cyan-400" />
              <h2 className="text-sm font-semibold text-slate-100">PostgreSQL 16 Engine & Connection Pool</h2>
            </div>
            <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
              db.status === "HEALTHY"
                ? "bg-emerald-950 text-emerald-400 border-emerald-800/60"
                : "bg-red-950 text-red-400 border-red-800/60"
            }`}>
              {db.status || "UNKNOWN"}
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 font-mono text-xs">
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">Query Latency</div>
              <div className="text-emerald-400 font-bold mt-1">{db.latency_ms ?? 0} ms</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">Engine Dialect</div>
              <div className="text-cyan-400 font-bold mt-1 uppercase">{db.pool?.dialect ?? "sqlite"}</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">Driver Layer</div>
              <div className="text-slate-300 font-bold mt-1">{db.pool?.driver ?? "asyncpg"}</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">Pool Size</div>
              <div className="text-slate-200 mt-1">{db.pool?.pool_size ?? 20} max</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">Checked In / Out</div>
              <div className="text-slate-200 mt-1">{db.pool?.checked_in ?? 0} / {db.pool?.checked_out ?? 0}</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">Pool Overflow</div>
              <div className="text-slate-200 mt-1">{db.pool?.overflow ?? 0}</div>
            </div>
          </div>
        </div>

        {/* Redis 7 Cache & Task Queue Telemetry */}
        <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div className="flex items-center space-x-2">
              <Server className="w-5 h-5 text-red-400" />
              <h2 className="text-sm font-semibold text-slate-100">Redis 7 Cluster & Cache Coordinator</h2>
            </div>
            <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
              redis.connected
                ? "bg-emerald-950 text-emerald-400 border-emerald-800/60"
                : "bg-amber-950 text-amber-400 border-amber-800/60"
            }`}>
              {redis.status || "UNREACHABLE"}
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 font-mono text-xs">
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">Ping Latency</div>
              <div className="text-emerald-400 font-bold mt-1">{redis.latency_ms ?? 0} ms</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">Memory Footprint</div>
              <div className="text-red-400 font-bold mt-1">{redis.details?.used_memory_human ?? "N/A"}</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">Connected Clients</div>
              <div className="text-slate-300 font-bold mt-1">{redis.details?.connected_clients ?? (redis.connected ? 1 : 0)}</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">ARQ Queue Length</div>
              <div className="text-cyan-400 font-bold mt-1">{workers.queue_length ?? 0} pending</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">Failed Jobs (24h)</div>
              <div className={`${(workers.failed_jobs_24h || 0) > 0 ? "text-red-400 font-bold" : "text-emerald-400"} mt-1`}>
                {workers.failed_jobs_24h ?? 0}
              </div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-[10px] text-slate-500 uppercase">Worker Coordinator</div>
              <div className="text-slate-300 mt-1">{workers.status || "STANDBY"}</div>
            </div>
          </div>
        </div>
      </div>

      {/* Automated Backup & Disaster Recovery Section */}
      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-3 border-b border-slate-800 gap-3">
          <div className="flex items-center space-x-2">
            <Archive className="w-5 h-5 text-emerald-400" />
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Disaster Recovery & PostgreSQL Backup Vault</h2>
              <p className="text-[11px] text-slate-400">
                Encrypted snapshots with cryptographic SHA-256 verification and atomic rollback protection.
              </p>
            </div>
          </div>
          <button
            onClick={handleCreateBackup}
            disabled={actionLoading}
            className="flex items-center space-x-2 px-3.5 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-xs font-semibold shadow-lg shadow-emerald-500/20 transition-all disabled:opacity-50"
          >
            <Archive className="w-4 h-4" />
            <span>Create Snapshot Now</span>
          </button>
        </div>

        {/* Backups Table */}
        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 text-[10px] uppercase">
                <th className="py-2.5 px-3">Filename</th>
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3">Size</th>
                <th className="py-2.5 px-3">SHA-256 Checksum</th>
                <th className="py-2.5 px-3">Integrity</th>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {backups.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-slate-500 text-xs">
                    No backup archives found. Click "Create Snapshot Now" to generate an initial baseline.
                  </td>
                </tr>
              ) : (
                backups.map((b) => (
                  <tr key={b.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 px-3 text-slate-200 font-semibold">{b.filename}</td>
                    <td className="py-3 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] ${
                        b.backup_type === "SCHEDULED" ? "bg-cyan-950 text-cyan-400" : "bg-purple-950 text-purple-400"
                      }`}>
                        {b.backup_type}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-slate-400">{(b.size_bytes / 1024).toFixed(1)} KB</td>
                    <td className="py-3 px-3 text-slate-400 font-mono" title={b.sha256_hash}>
                      {b.sha256_hash ? `${b.sha256_hash.substring(0, 12)}...` : "N/A"}
                    </td>
                    <td className="py-3 px-3">
                      {b.is_verified ? (
                        <span className="inline-flex items-center space-x-1 text-emerald-400 text-[11px]">
                          <ShieldCheck className="w-3.5 h-3.5" />
                          <span>VERIFIED</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center space-x-1 text-amber-400 text-[11px]">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          <span>UNVERIFIED</span>
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 text-slate-400 text-[11px]">
                      {new Date(b.created_at).toLocaleString()}
                    </td>
                    <td className="py-3 px-3 text-right space-x-2">
                      <button
                        onClick={() => handleVerifyBackup(b.id)}
                        disabled={actionLoading}
                        className="px-2 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-[10px] transition-colors"
                      >
                        Verify
                      </button>
                      <button
                        onClick={() => handleRestoreBackup(b.id, b.filename)}
                        disabled={actionLoading}
                        className="px-2 py-1 bg-red-950 hover:bg-red-900 text-red-300 border border-red-800/50 rounded text-[10px] transition-colors"
                      >
                        Restore
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
