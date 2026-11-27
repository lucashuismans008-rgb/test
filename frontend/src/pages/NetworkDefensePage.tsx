import React, { useEffect, useState } from "react";
import { ShieldAlert, AlertTriangle, Wifi, Search, RefreshCw, ChevronDown } from "lucide-react";
import { api } from "../services/api";

interface NetworkAnomaly {
  id: number;
  source_ip: string;
  destination_ip: string | null;
  destination_port: number | null;
  protocol: string;
  anomaly_type: string;
  severity: string;
  confidence: number;
  connection_count: number;
  evidence: Record<string, unknown>;
  created_at: string;
}

interface NetworkStats {
  total_anomalies: number;
  anomaly_type_breakdown: Record<string, number>;
  severity_breakdown: Record<string, number>;
  top_attacking_ips: { ip: string; count: number }[];
}

const severityColor: Record<string, string> = {
  CRITICAL: "text-red-400 bg-red-500/10 border-red-500/30",
  HIGH:     "text-orange-400 bg-orange-500/10 border-orange-500/30",
  MEDIUM:   "text-yellow-400 bg-yellow-500/10 border-yellow-500/30",
  LOW:      "text-blue-400 bg-blue-500/10 border-blue-500/30",
};

const anomalyTypeLabel: Record<string, string> = {
  PORT_SCAN:     "Port Scan",
  BEACONING:     "Beaconing",
  DNS_TUNNELING: "DNS Tunneling",
  C2_PATTERN:    "C2 Pattern",
  CONN_FLOOD:    "Conn. Flood",
  UNUSUAL_PORT:  "Unusual Port",
  LATERAL_MOVE:  "Lateral Movement",
};

export const NetworkDefensePage: React.FC = () => {
  const [anomalies, setAnomalies] = useState<NetworkAnomaly[]>([]);
  const [stats, setStats] = useState<NetworkStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [filterSev, setFilterSev] = useState("");
  const [filterType, setFilterType] = useState("");
  const [expanded, setExpanded] = useState<number | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const [a, s] = await Promise.all([
        api.get("/network-defense/anomalies?limit=200"),
        api.get("/network-defense/stats"),
      ]);
      setAnomalies(a.data || []);
      setStats(s.data);
    } catch {
      /* noop */
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  const filtered = anomalies.filter((e) => {
    if (filterSev && e.severity !== filterSev) return false;
    if (filterType && e.anomaly_type !== filterType) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center">
            <ShieldAlert className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-100">Network Defense (NIDS)</h1>
            <p className="text-xs text-slate-400">Real-time network intrusion detection and anomaly analysis</p>
          </div>
        </div>
        <button onClick={load} className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded-lg text-xs text-slate-300 border border-slate-700 transition-colors">
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh</span>
        </button>
      </div>

      {/* Stats */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div className="text-2xl font-bold text-cyan-400">{stats.total_anomalies}</div>
            <div className="text-xs text-slate-400 mt-1">Total Anomalies</div>
          </div>
          {Object.entries(stats.anomaly_type_breakdown).slice(0, 3).map(([type, count]) => (
            <div key={type} className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-2xl font-bold text-orange-400">{count}</div>
              <div className="text-xs text-slate-400 mt-1">{anomalyTypeLabel[type] ?? type}</div>
            </div>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Anomaly Feed */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl">
          <div className="p-4 border-b border-slate-800 flex items-center justify-between flex-wrap gap-3">
            <h2 className="text-sm font-semibold text-slate-200 flex items-center space-x-2">
              <AlertTriangle className="w-4 h-4 text-orange-400" />
              <span>Network Anomalies</span>
            </h2>
            <div className="flex items-center space-x-2">
              <select
                value={filterSev}
                onChange={(e) => setFilterSev(e.target.value)}
                className="bg-slate-800 border border-slate-700 rounded-lg text-xs text-slate-300 px-2 py-1.5"
              >
                <option value="">All Severities</option>
                {["CRITICAL","HIGH","MEDIUM","LOW"].map(s => <option key={s} value={s}>{s}</option>)}
              </select>
              <select
                value={filterType}
                onChange={(e) => setFilterType(e.target.value)}
                className="bg-slate-800 border border-slate-700 rounded-lg text-xs text-slate-300 px-2 py-1.5"
              >
                <option value="">All Types</option>
                {Object.entries(anomalyTypeLabel).map(([k,v]) => <option key={k} value={k}>{v}</option>)}
              </select>
            </div>
          </div>
          <div className="divide-y divide-slate-800 max-h-[500px] overflow-y-auto">
            {loading ? (
              <div className="p-8 text-center text-slate-500 text-sm">Loading anomalies…</div>
            ) : filtered.length === 0 ? (
              <div className="p-8 text-center text-slate-500 text-sm">No anomalies detected yet. Ingest connection data to begin analysis.</div>
            ) : filtered.map((ev) => (
              <div key={ev.id}>
                <button
                  className="w-full text-left p-4 hover:bg-slate-800/40 transition-colors"
                  onClick={() => setExpanded(expanded === ev.id ? null : ev.id)}
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-3">
                      <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${severityColor[ev.severity] ?? "text-slate-400 bg-slate-800 border-slate-700"}`}>
                        {ev.severity}
                      </span>
                      <span className="text-xs font-medium text-slate-200">{anomalyTypeLabel[ev.anomaly_type] ?? ev.anomaly_type}</span>
                    </div>
                    <ChevronDown className={`w-4 h-4 text-slate-500 transition-transform ${expanded === ev.id ? "rotate-180" : ""}`} />
                  </div>
                  <div className="mt-1 text-xs text-slate-400 font-mono">
                    {ev.source_ip} → {ev.destination_ip ?? "various"}{ev.destination_port ? `:${ev.destination_port}` : ""} &nbsp;·&nbsp; {ev.connection_count} conns &nbsp;·&nbsp; {ev.confidence}% confidence
                  </div>
                </button>
                {expanded === ev.id && (
                  <div className="px-4 pb-4 bg-slate-950/50">
                    <pre className="text-xs text-slate-300 bg-slate-900 rounded-lg p-3 overflow-x-auto whitespace-pre-wrap">
                      {JSON.stringify(ev.evidence, null, 2)}
                    </pre>
                    <div className="text-xs text-slate-500 mt-2">{new Date(ev.created_at).toLocaleString()}</div>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Top Attacking IPs */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl">
          <div className="p-4 border-b border-slate-800">
            <h2 className="text-sm font-semibold text-slate-200 flex items-center space-x-2">
              <Wifi className="w-4 h-4 text-cyan-400" />
              <span>Top Attacking IPs</span>
            </h2>
          </div>
          <div className="p-4 space-y-2">
            {stats?.top_attacking_ips?.length ? stats.top_attacking_ips.map((item, i) => (
              <div key={i} className="flex items-center justify-between p-2 bg-slate-800/50 rounded-lg">
                <span className="text-xs font-mono text-slate-300">{item.ip}</span>
                <span className="text-xs font-bold text-orange-400">{item.count}</span>
              </div>
            )) : (
              <div className="text-xs text-slate-500 text-center py-6">No data yet</div>
            )}
          </div>
          {stats && (
            <div className="p-4 border-t border-slate-800">
              <h3 className="text-xs font-semibold text-slate-400 mb-3">Severity Breakdown</h3>
              <div className="space-y-1.5">
                {Object.entries(stats.severity_breakdown).map(([sev, count]) => (
                  <div key={sev} className="flex items-center justify-between">
                    <span className={`text-[10px] font-bold ${severityColor[sev]?.split(" ")[0] ?? "text-slate-400"}`}>{sev}</span>
                    <span className="text-xs text-slate-300">{count}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
