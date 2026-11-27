import React, { useEffect, useState } from "react";
import { BarChart3, TrendingUp, Shield, AlertTriangle, RefreshCw, Target } from "lucide-react";
import { api } from "../services/api";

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

interface NetworkStats {
  total_anomalies: number;
  severity_breakdown: Record<string, number>;
}

const riskLevel = (score: number): { label: string; color: string } => {
  if (score >= 70) return { label: "CRITICAL", color: "text-red-400" };
  if (score >= 50) return { label: "HIGH", color: "text-orange-400" };
  if (score >= 25) return { label: "MEDIUM", color: "text-yellow-400" };
  return { label: "LOW", color: "text-green-400" };
};

export const RiskOverviewPage: React.FC = () => {
  const [overview, setOverview] = useState<RiskOverview | null>(null);
  const [netStats, setNetStats] = useState<NetworkStats | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [o, n] = await Promise.all([
        api.get("/attack-path/risk-overview"),
        api.get("/network-defense/stats"),
      ]);
      setOverview(o.data);
      setNetStats(n.data);
    } catch {/* noop */} finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  const risk = overview ? riskLevel(overview.overall_risk_score) : null;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center">
            <BarChart3 className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-100">Security Risk Overview</h1>
            <p className="text-xs text-slate-400">Organisation-wide risk posture and recommended actions</p>
          </div>
        </div>
        <button onClick={load} className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded-lg text-xs text-slate-300 border border-slate-700 transition-colors">
          <RefreshCw className="w-3.5 h-3.5" /><span>Refresh</span>
        </button>
      </div>

      {loading ? (
        <div className="text-center text-slate-500 py-16">Loading risk data…</div>
      ) : (
        <>
          {/* Overall Risk Gauge */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="md:col-span-1 bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col items-center justify-center">
              <div className="text-xs text-slate-400 uppercase tracking-wider mb-4">Overall Risk Score</div>
              <div className={`text-7xl font-black ${risk?.color ?? "text-cyan-400"}`}>
                {overview?.overall_risk_score ?? 0}
              </div>
              <div className="mt-2 text-xs font-bold text-slate-400">/ 100</div>
              <div className={`mt-3 text-sm font-bold px-3 py-1 rounded-full border ${
                risk?.color === "text-red-400" ? "border-red-500/40 bg-red-500/10 text-red-400" :
                risk?.color === "text-orange-400" ? "border-orange-500/40 bg-orange-500/10 text-orange-400" :
                risk?.color === "text-yellow-400" ? "border-yellow-500/40 bg-yellow-500/10 text-yellow-400" :
                "border-green-500/40 bg-green-500/10 text-green-400"
              }`}>
                {risk?.label ?? "UNKNOWN"}
              </div>
              <div className="mt-4 w-full h-2 bg-slate-700 rounded-full overflow-hidden">
                <div className={`h-full rounded-full transition-all ${
                  (overview?.overall_risk_score ?? 0) >= 70 ? "bg-red-500" :
                  (overview?.overall_risk_score ?? 0) >= 50 ? "bg-orange-500" :
                  (overview?.overall_risk_score ?? 0) >= 25 ? "bg-yellow-500" : "bg-green-500"
                }`} style={{width:`${overview?.overall_risk_score ?? 0}%`}} />
              </div>
            </div>

            {/* Risk Breakdown */}
            <div className="md:col-span-2 grid grid-cols-2 gap-4">
              {[
                { label: "Total Assets", value: overview?.total_assets, color: "text-cyan-400", icon: Shield },
                { label: "Critical Vulns", value: overview?.critical_vulnerabilities, color: "text-red-400", icon: AlertTriangle },
                { label: "Attack Paths", value: overview?.attack_paths_total, color: "text-orange-400", icon: Target },
                { label: "Network Anomalies", value: netStats?.total_anomalies, color: "text-yellow-400", icon: TrendingUp },
                { label: "High Vulnerabilities", value: overview?.high_vulnerabilities, color: "text-orange-400", icon: AlertTriangle },
                { label: "Critical Paths", value: overview?.critical_paths, color: "text-red-400", icon: Target },
              ].map(({ label, value, color, icon: Icon }) => (
                <div key={label} className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                  <div className="flex items-center space-x-2 mb-2">
                    <Icon className={`w-4 h-4 ${color}`} />
                    <span className="text-xs text-slate-400">{label}</span>
                  </div>
                  <div className={`text-2xl font-bold ${color}`}>{value ?? 0}</div>
                </div>
              ))}
            </div>
          </div>

          {/* Top Exposed Assets */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl">
            <div className="p-4 border-b border-slate-800">
              <h2 className="text-sm font-semibold text-slate-200">Top 10 Riskiest Assets</h2>
            </div>
            <div className="p-4 space-y-2">
              {(overview?.top_exposed_assets ?? []).length === 0 ? (
                <div className="text-xs text-slate-500 text-center py-6">No asset data. Add assets via the Attack Surface module.</div>
              ) : (overview?.top_exposed_assets ?? []).map((a, i) => (
                <div key={i} className="flex items-center space-x-3 p-3 bg-slate-800/40 rounded-lg">
                  <div className="text-xs font-bold text-slate-500 w-5">{i + 1}</div>
                  <div className="flex-1 text-xs text-slate-300">{a.name}</div>
                  <div className="flex items-center space-x-2">
                    <div className="w-24 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                      <div className={`h-full rounded-full ${a.risk_score >= 7 ? "bg-red-500" : a.risk_score >= 5 ? "bg-orange-500" : "bg-yellow-500"}`}
                        style={{width:`${Math.min(100, a.risk_score * 10)}%`}} />
                    </div>
                    <span className={`text-xs font-bold ${a.risk_score >= 7 ? "text-red-400" : a.risk_score >= 5 ? "text-orange-400" : "text-yellow-400"}`}>
                      {a.risk_score.toFixed(1)}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Recommended Actions */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
            <h2 className="text-sm font-semibold text-slate-200 mb-4">Recommended Security Actions</h2>
            <div className="space-y-3">
              {(overview?.critical_vulnerabilities ?? 0) > 0 && (
                <div className="flex items-start space-x-3 p-3 bg-red-500/5 border border-red-500/20 rounded-lg">
                  <AlertTriangle className="w-4 h-4 text-red-400 mt-0.5 shrink-0" />
                  <div className="text-xs text-red-300">
                    <strong>{overview?.critical_vulnerabilities} critical vulnerabilities</strong> require immediate patching. Review the Vulnerability Management module.
                  </div>
                </div>
              )}
              {(overview?.critical_paths ?? 0) > 0 && (
                <div className="flex items-start space-x-3 p-3 bg-orange-500/5 border border-orange-500/20 rounded-lg">
                  <Target className="w-4 h-4 text-orange-400 mt-0.5 shrink-0" />
                  <div className="text-xs text-orange-300">
                    <strong>{overview?.critical_paths} critical attack paths</strong> identified. Review the Attack Path Analysis module for remediation steps.
                  </div>
                </div>
              )}
              {(netStats?.total_anomalies ?? 0) > 0 && (
                <div className="flex items-start space-x-3 p-3 bg-yellow-500/5 border border-yellow-500/20 rounded-lg">
                  <TrendingUp className="w-4 h-4 text-yellow-400 mt-0.5 shrink-0" />
                  <div className="text-xs text-yellow-300">
                    <strong>{netStats?.total_anomalies} network anomalies</strong> detected. Review the Network Defense module for suspicious connections.
                  </div>
                </div>
              )}
              {(overview?.critical_vulnerabilities ?? 0) === 0 && (overview?.critical_paths ?? 0) === 0 && (netStats?.total_anomalies ?? 0) === 0 && (
                <div className="flex items-start space-x-3 p-3 bg-green-500/5 border border-green-500/20 rounded-lg">
                  <Shield className="w-4 h-4 text-green-400 mt-0.5 shrink-0" />
                  <div className="text-xs text-green-300">
                    No critical issues detected. Maintain continuous monitoring and keep all systems updated.
                  </div>
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};
