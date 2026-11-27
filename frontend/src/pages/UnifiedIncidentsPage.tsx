import React, { useEffect, useState } from "react";
import { Layers, RefreshCw, AlertTriangle, ChevronDown, Users, Wifi, Server } from "lucide-react";
import { api } from "../services/api";

interface CorrelatedIncident {
  id: number;
  title: string;
  severity: string;
  status: string;
  source_modules: string[];
  related_endpoints: number[];
  related_ips: string[];
  related_users: string[];
  confidence_score: number;
  recommended_response: string | null;
  evidence_summary: Record<string, unknown>;
  created_at: string;
}

interface UnifiedStats {
  total: number;
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
  by_source_module: Record<string, number>;
}

const severityColor: Record<string, string> = {
  CRITICAL: "text-red-400 bg-red-500/10 border-red-500/30",
  HIGH:     "text-orange-400 bg-orange-500/10 border-orange-500/30",
  MEDIUM:   "text-yellow-400 bg-yellow-500/10 border-yellow-500/30",
  LOW:      "text-blue-400 bg-blue-500/10 border-blue-500/30",
};

const statusColor: Record<string, string> = {
  ACTIVE:        "text-red-400 bg-red-500/10 border-red-500/30",
  INVESTIGATING: "text-yellow-400 bg-yellow-500/10 border-yellow-500/30",
  RESOLVED:      "text-green-400 bg-green-500/10 border-green-500/30",
};

export const UnifiedIncidentsPage: React.FC = () => {
  const [incidents, setIncidents] = useState<CorrelatedIncident[]>([]);
  const [stats, setStats] = useState<UnifiedStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [correlating, setCorrelating] = useState(false);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [filterStatus, setFilterStatus] = useState("");
  const [filterSev, setFilterSev] = useState("");
  const [assignTarget, setAssignTarget] = useState<number | null>(null);
  const [assigneeEmail, setAssigneeEmail] = useState("");

  const load = async () => {
    setLoading(true);
    try {
      const [i, s] = await Promise.all([
        api.get("/unified-incidents/?limit=200"),
        api.get("/unified-incidents/stats"),
      ]);
      setIncidents(i.data || []);
      setStats(s.data);
    } catch {/* noop */} finally {
      setLoading(false);
    }
  };

  const triggerCorrelation = async () => {
    setCorrelating(true);
    try {
      await api.post("/unified-incidents/correlate");
      load();
    } catch {/* noop */} finally {
      setCorrelating(false);
    }
  };

  const assign = async (id: number) => {
    if (!assigneeEmail.trim()) return;
    try {
      await api.post(`/unified-incidents/${id}/assign`, { assignee: assigneeEmail });
      setAssignTarget(null);
      setAssigneeEmail("");
      load();
    } catch {/* noop */}
  };

  useEffect(() => { load(); }, []);

  const filtered = incidents.filter(i => {
    if (filterStatus && i.status !== filterStatus) return false;
    if (filterSev && i.severity !== filterSev) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-xl bg-red-500/10 border border-red-500/30 flex items-center justify-center">
            <Layers className="w-5 h-5 text-red-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-100">Unified Incident Correlation</h1>
            <p className="text-xs text-slate-400">Cross-module correlated security incident management</p>
          </div>
        </div>
        <div className="flex items-center space-x-2">
          <button onClick={triggerCorrelation} disabled={correlating}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-red-600 hover:bg-red-500 disabled:opacity-50 rounded-lg text-xs text-white font-medium border border-red-500 transition-colors">
            <Layers className="w-3.5 h-3.5" /><span>{correlating ? "Correlating…" : "Run Correlation"}</span>
          </button>
          <button onClick={load} className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded-lg text-xs text-slate-300 border border-slate-700 transition-colors">
            <RefreshCw className="w-3.5 h-3.5" /><span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Stats */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div className="text-2xl font-bold text-cyan-400">{stats.total}</div>
            <div className="text-xs text-slate-400 mt-1">Total Correlated</div>
          </div>
          {Object.entries(stats.by_status).map(([status, count]) => (
            <div key={status} className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-2xl font-bold text-orange-400">{count}</div>
              <div className="text-xs text-slate-400 mt-1 capitalize">{status.toLowerCase()}</div>
            </div>
          ))}
        </div>
      )}

      {/* Filters */}
      <div className="flex items-center space-x-3">
        <select value={filterStatus} onChange={e => setFilterStatus(e.target.value)}
          className="bg-slate-800 border border-slate-700 rounded-lg text-xs text-slate-300 px-2 py-1.5">
          <option value="">All Statuses</option>
          {["ACTIVE","INVESTIGATING","RESOLVED"].map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <select value={filterSev} onChange={e => setFilterSev(e.target.value)}
          className="bg-slate-800 border border-slate-700 rounded-lg text-xs text-slate-300 px-2 py-1.5">
          <option value="">All Severities</option>
          {["CRITICAL","HIGH","MEDIUM","LOW"].map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <span className="text-xs text-slate-500">{filtered.length} incidents</span>
      </div>

      {/* Incident list */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl divide-y divide-slate-800">
        {loading ? (
          <div className="p-8 text-center text-slate-500 text-sm">Loading correlated incidents…</div>
        ) : filtered.length === 0 ? (
          <div className="p-8 text-center text-slate-500 text-sm">
            <div className="font-semibold text-slate-400 mb-1">No security incidents detected.</div>
            <div>No correlated incidents yet. Click &quot;Run Correlation&quot; to analyse current security events.</div>
          </div>
        ) : filtered.map(ci => (
          <div key={ci.id}>
            <button className="w-full text-left p-4 hover:bg-slate-800/40 transition-colors"
              onClick={() => setExpanded(expanded === ci.id ? null : ci.id)}>
              <div className="flex items-start justify-between">
                <div className="flex-1 mr-3 space-y-1.5">
                  <div className="flex items-center space-x-2 flex-wrap gap-1">
                    <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${severityColor[ci.severity] ?? "text-slate-400 bg-slate-800 border-slate-700"}`}>
                      {ci.severity}
                    </span>
                    <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${statusColor[ci.status] ?? "text-slate-400 bg-slate-800 border-slate-700"}`}>
                      {ci.status}
                    </span>
                    {ci.source_modules.map(m => (
                      <span key={m} className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-400">{m}</span>
                    ))}
                  </div>
                  <div className="text-xs font-medium text-slate-200">{ci.title}</div>
                  <div className="flex items-center space-x-4 text-xs text-slate-500">
                    {ci.related_endpoints.length > 0 && <span className="flex items-center space-x-1"><Server className="w-3 h-3" /><span>{ci.related_endpoints.length} endpoint(s)</span></span>}
                    {ci.related_ips.length > 0 && <span className="flex items-center space-x-1"><Wifi className="w-3 h-3" /><span>{ci.related_ips.join(", ")}</span></span>}
                    <span>Confidence: <strong className="text-cyan-400">{ci.confidence_score}%</strong></span>
                  </div>
                </div>
                <ChevronDown className={`w-4 h-4 text-slate-500 mt-1 shrink-0 transition-transform ${expanded === ci.id ? "rotate-180" : ""}`} />
              </div>
            </button>
            {expanded === ci.id && (
              <div className="px-4 pb-4 bg-slate-950/50 space-y-3">
                {ci.recommended_response && (
                  <div className="p-3 bg-cyan-500/5 border border-cyan-500/20 rounded-lg text-xs text-cyan-300">
                    <strong className="text-cyan-400">Recommended Response:</strong> {ci.recommended_response}
                  </div>
                )}
                <div>
                  <div className="text-xs font-semibold text-slate-400 mb-1">Evidence Summary:</div>
                  <pre className="text-xs text-slate-300 bg-slate-900 rounded-lg p-3 overflow-x-auto whitespace-pre-wrap">
                    {JSON.stringify(ci.evidence_summary, null, 2)}
                  </pre>
                </div>
                {assignTarget === ci.id ? (
                  <div className="flex items-center space-x-2">
                    <input value={assigneeEmail} onChange={e => setAssigneeEmail(e.target.value)}
                      placeholder="Analyst email…"
                      className="flex-1 bg-slate-800 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200 placeholder-slate-500" />
                    <button onClick={() => assign(ci.id)}
                      className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white text-xs rounded-lg">Assign</button>
                    <button onClick={() => setAssignTarget(null)}
                      className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded-lg">Cancel</button>
                  </div>
                ) : (
                  <button onClick={() => setAssignTarget(ci.id)}
                    className="text-xs text-cyan-400 hover:text-cyan-300 underline underline-offset-2">
                    Assign to analyst
                  </button>
                )}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
};
