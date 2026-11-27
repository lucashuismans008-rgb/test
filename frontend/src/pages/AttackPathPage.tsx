import React, { useEffect, useState } from "react";
import { GitBranch, AlertTriangle, RefreshCw, Shield, ChevronDown } from "lucide-react";
import { api } from "../services/api";

interface AttackPath {
  id: number;
  title: string;
  risk_priority: string;
  attack_techniques: string[];
  remediation_steps: string[];
  path_nodes: number[];
  analyzed_at: string;
}

interface RiskOverview {
  overall_risk_score: number;
  total_assets: number;
  total_vulnerabilities: number;
  critical_vulnerabilities: number;
  high_vulnerabilities: number;
  attack_paths_total: number;
  critical_paths: number;
  high_paths: number;
  top_exposed_assets: { id: number; name: string; risk_score: number }[];
}

const priorityColor: Record<string, string> = {
  CRITICAL: "text-red-400 bg-red-500/10 border-red-500/30",
  HIGH:     "text-orange-400 bg-orange-500/10 border-orange-500/30",
  MEDIUM:   "text-yellow-400 bg-yellow-500/10 border-yellow-500/30",
  LOW:      "text-blue-400 bg-blue-500/10 border-blue-500/30",
};

export const AttackPathPage: React.FC = () => {
  const [paths, setPaths] = useState<AttackPath[]>([]);
  const [overview, setOverview] = useState<RiskOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [filterPriority, setFilterPriority] = useState("");
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const [p, o] = await Promise.all([
        api.get("/attack-path/paths"),
        api.get("/attack-path/risk-overview"),
      ]);
      setPaths(p.data || []);
      setOverview(o.data);
    } catch {/* noop */} finally {
      setLoading(false);
    }
  };

  const triggerAnalysis = async () => {
    setAnalyzing(true);
    setError(null);
    try {
      const r = await api.post("/attack-path/analyze");
      setPaths(r.data.paths || []);
    } catch (e: any) {
      setError(e?.response?.data?.detail ?? "Failed to run analysis. Admin role required.");
    } finally {
      setAnalyzing(false);
      load();
    }
  };

  useEffect(() => { load(); }, []);

  const filtered = paths.filter(p => !filterPriority || p.risk_priority === filterPriority);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-xl bg-orange-500/10 border border-orange-500/30 flex items-center justify-center">
            <GitBranch className="w-5 h-5 text-orange-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-100">Attack Path Analysis</h1>
            <p className="text-xs text-slate-400">Read-only attack graph analysis — no exploitation performed</p>
          </div>
        </div>
        <div className="flex items-center space-x-2">
          <button onClick={triggerAnalysis} disabled={analyzing}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-orange-600 hover:bg-orange-500 disabled:opacity-50 rounded-lg text-xs text-white font-medium border border-orange-500 transition-colors">
            <Shield className="w-3.5 h-3.5" /><span>{analyzing ? "Analyzing…" : "Re-analyze"}</span>
          </button>
          <button onClick={load} className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded-lg text-xs text-slate-300 border border-slate-700 transition-colors">
            <RefreshCw className="w-3.5 h-3.5" /><span>Refresh</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-xl text-xs text-red-400">{error}</div>
      )}

      {/* Overview cards */}
      {overview && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div className="text-3xl font-bold text-orange-400">{overview.overall_risk_score}</div>
            <div className="text-xs text-slate-400 mt-1">Overall Risk Score</div>
            <div className="mt-2 w-full h-1.5 bg-slate-700 rounded-full overflow-hidden">
              <div className="h-full bg-orange-500 rounded-full" style={{width:`${overview.overall_risk_score}%`}} />
            </div>
          </div>
          <div className="bg-slate-900 border border-red-500/20 rounded-xl p-4">
            <div className="text-2xl font-bold text-red-400">{overview.critical_paths}</div>
            <div className="text-xs text-slate-400 mt-1">Critical Attack Paths</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div className="text-2xl font-bold text-yellow-400">{overview.critical_vulnerabilities}</div>
            <div className="text-xs text-slate-400 mt-1">Critical Vulnerabilities</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div className="text-2xl font-bold text-cyan-400">{overview.total_assets}</div>
            <div className="text-xs text-slate-400 mt-1">Total Assets</div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Attack Paths */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl">
          <div className="p-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Attack Paths</h2>
            <select value={filterPriority} onChange={e => setFilterPriority(e.target.value)}
              className="bg-slate-800 border border-slate-700 rounded-lg text-xs text-slate-300 px-2 py-1.5">
              <option value="">All Priorities</option>
              {["CRITICAL","HIGH","MEDIUM","LOW"].map(p => <option key={p} value={p}>{p}</option>)}
            </select>
          </div>
          <div className="divide-y divide-slate-800 max-h-[600px] overflow-y-auto">
            {loading ? (
              <div className="p-8 text-center text-slate-500 text-sm">Loading paths…</div>
            ) : filtered.length === 0 ? (
              <div className="p-8 text-center text-slate-500 text-sm">
                No attack paths identified. Click "Re-analyze" to build the attack graph from current assets.
              </div>
            ) : filtered.map(p => (
              <div key={p.id}>
                <button className="w-full text-left p-4 hover:bg-slate-800/40 transition-colors"
                  onClick={() => setExpanded(expanded === p.id ? null : p.id)}>
                  <div className="flex items-start justify-between">
                    <div className="flex-1 mr-3">
                      <div className="flex items-center space-x-2 mb-1">
                        <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${priorityColor[p.risk_priority] ?? "text-slate-400 bg-slate-800 border-slate-700"}`}>
                          {p.risk_priority}
                        </span>
                      </div>
                      <div className="text-xs font-medium text-slate-200">{p.title}</div>
                      <div className="text-xs text-slate-500 mt-1 font-mono">
                        Techniques: {p.attack_techniques.slice(0,4).join(", ")}
                      </div>
                    </div>
                    <ChevronDown className={`w-4 h-4 text-slate-500 mt-1 shrink-0 transition-transform ${expanded === p.id ? "rotate-180" : ""}`} />
                  </div>
                </button>
                {expanded === p.id && (
                  <div className="px-4 pb-4 bg-slate-950/50">
                    <div className="text-xs font-semibold text-slate-400 mb-2">Remediation Steps:</div>
                    <ul className="space-y-1.5">
                      {p.remediation_steps.map((step, i) => (
                        <li key={i} className="flex items-start space-x-2 text-xs text-slate-300">
                          <span className="text-orange-400 font-bold shrink-0">{i + 1}.</span>
                          <span>{step}</span>
                        </li>
                      ))}
                    </ul>
                    <div className="text-xs text-slate-500 mt-3">
                      Analyzed: {new Date(p.analyzed_at).toLocaleString()}
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Top Exposed Assets */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl">
          <div className="p-4 border-b border-slate-800">
            <h2 className="text-sm font-semibold text-slate-200">Top Exposed Assets</h2>
          </div>
          <div className="p-4 space-y-2">
            {overview?.top_exposed_assets?.length ? overview.top_exposed_assets.map((a, i) => (
              <div key={i} className="flex items-center justify-between p-2 bg-slate-800/50 rounded-lg">
                <span className="text-xs text-slate-300 truncate max-w-[140px]">{a.name}</span>
                <div className="flex items-center space-x-2">
                  <div className="w-12 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                    <div className="h-full bg-orange-500 rounded-full" style={{width:`${Math.min(100, a.risk_score * 10)}%`}} />
                  </div>
                  <span className="text-xs font-bold text-orange-400">{a.risk_score.toFixed(1)}</span>
                </div>
              </div>
            )) : (
              <div className="text-xs text-slate-500 text-center py-6">No asset data yet</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
