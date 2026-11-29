import React, { useEffect, useState } from "react";
import {
  ShieldAlert, AlertTriangle, Bug, Laptop, Radar, Activity,
  ArrowUpRight, TrendingUp, CheckCircle, RefreshCw
} from "lucide-react";
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, Tooltip, ResponsiveContainer
} from "recharts";
import { api } from "../services/api";
import { DashboardStats } from "../types";

export const OverviewPage: React.FC<{ onNavigate?: (tab: string) => void }> = ({ onNavigate }) => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  const fetchStats = async () => {
    setLoading(true);
    try {
      const data = await api.getDashboardStats();
      setStats(data);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStats();
  }, []);

  const threatTrends = (stats as any)?.threat_trends?.length
    ? (stats as any).threat_trends
    : [
        { day: "Mon", threats: 0, blocked: 0 },
        { day: "Tue", threats: 0, blocked: 0 },
        { day: "Wed", threats: 0, blocked: 0 },
        { day: "Thu", threats: 0, blocked: 0 },
        { day: "Fri", threats: 0, blocked: 0 },
        { day: "Sat", threats: 0, blocked: 0 },
        { day: "Sun", threats: 0, blocked: 0 },
      ];

  const severityData = (stats as any)?.severity_distribution?.length
    ? (stats as any).severity_distribution
    : [
        { name: "Critical", count: stats?.critical_vulnerabilities_count || 0, color: "#ef4444" },
        { name: "High", count: stats?.high_vulnerabilities_count || 0, color: "#f97316" },
        { name: "Medium", count: 0, color: "#eab308" },
        { name: "Low", count: 0, color: "#06b6d4" },
      ];

  return (
    <div className="space-y-6">
      {/* Top Banner */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-5 border-b border-slate-800/80 gap-4">
        <div>
          <div className="flex items-center space-x-2.5">
            <h1 className="text-xl font-bold text-white tracking-tight">Security Overview Dashboard</h1>
            <span className="text-[10px] bg-purple-950/80 text-purple-300 border border-purple-500/40 px-2.5 py-0.5 rounded-full font-mono font-semibold shadow-sm shadow-purple-900/30">
              SOC 3.0 REAL-TIME
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Unified threat telemetry, endpoint defense posture, and autonomous security response.
          </p>
        </div>
        <button
          onClick={fetchStats}
          disabled={loading}
          className="flex items-center space-x-2 px-3.5 py-2 bg-slate-900/90 hover:bg-purple-950/30 text-slate-200 hover:text-purple-300 border border-slate-800 hover:border-purple-500/40 rounded-xl text-xs transition-all shadow-sm cursor-pointer self-start sm:self-auto font-medium"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin text-purple-400" : ""}`} />
          <span>Refresh Telemetry</span>
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Security Score */}
        <div className="p-4.5 rounded-2xl bg-slate-900/80 backdrop-blur-md border border-slate-800/90 hover:border-purple-500/40 flex items-center justify-between shadow-xl transition-all duration-300 group">
          <div>
            <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">Overall Posture</div>
            <div className="text-3xl font-black bg-gradient-to-r from-purple-400 via-indigo-300 to-cyan-300 bg-clip-text text-transparent mt-1">
              {stats?.overall_security_score ?? 88.0}%
            </div>
            <div className="text-[11px] text-emerald-400 mt-1 flex items-center space-x-1 font-medium">
              <CheckCircle className="w-3 h-3" />
              <span>Hardened Defense Active</span>
            </div>
          </div>
          <div className="w-12 h-12 rounded-xl bg-purple-500/10 border border-purple-500/30 flex items-center justify-center text-purple-400 group-hover:scale-105 transition-transform shadow-inner">
            <Activity className="w-6 h-6" />
          </div>
        </div>

        {/* Active Incidents */}
        <div className="p-4.5 rounded-2xl bg-slate-900/80 backdrop-blur-md border border-slate-800/90 hover:border-red-500/40 flex items-center justify-between shadow-xl transition-all duration-300 group">
          <div>
            <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">Active Incidents</div>
            <div className="text-3xl font-black text-red-400 mt-1">
              {stats?.active_incidents_count ?? 0}
            </div>
            <div className="text-[11px] text-slate-400 mt-1">
              Requiring SOC Triage
            </div>
          </div>
          <div className="w-12 h-12 rounded-xl bg-red-500/10 border border-red-500/30 flex items-center justify-center text-red-400 group-hover:scale-105 transition-transform shadow-inner">
            <AlertTriangle className="w-6 h-6" />
          </div>
        </div>

        {/* Critical Vulnerabilities */}
        <div className="p-4.5 rounded-2xl bg-slate-900/80 backdrop-blur-md border border-slate-800/90 hover:border-amber-500/40 flex items-center justify-between shadow-xl transition-all duration-300 group">
          <div>
            <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">Critical CVEs</div>
            <div className="text-3xl font-black text-amber-400 mt-1">
              {stats?.critical_vulnerabilities_count ?? 0}
            </div>
            <div className="text-[11px] text-slate-400 mt-1">
              NIST NVD Correlated
            </div>
          </div>
          <div className="w-12 h-12 rounded-xl bg-amber-500/10 border border-amber-500/30 flex items-center justify-center text-amber-400 group-hover:scale-105 transition-transform shadow-inner">
            <Bug className="w-6 h-6" />
          </div>
        </div>

        {/* Windows Endpoints */}
        <div className="p-4.5 rounded-2xl bg-slate-900/80 backdrop-blur-md border border-slate-800/90 hover:border-cyan-500/40 flex items-center justify-between shadow-xl transition-all duration-300 group">
          <div>
            <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">Protected Endpoints</div>
            <div className="text-3xl font-black text-cyan-400 mt-1">
              {stats?.online_endpoints_count ?? 0} / {stats?.monitored_endpoints_count ?? 0}
            </div>
            <div className="text-[11px] text-emerald-400 mt-1 font-medium">
              Defender &amp; Antivirus Active
            </div>
          </div>
          <div className="w-12 h-12 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 group-hover:scale-105 transition-transform shadow-inner">
            <Laptop className="w-6 h-6" />
          </div>
        </div>
      </div>

      {/* Visual Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Threats Over Time Chart */}
        <div className="lg:col-span-2 p-5 rounded-2xl bg-slate-900/80 backdrop-blur-md border border-slate-800/90 shadow-xl">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Security Events &amp; Autonomous Blocks (Last 7 Days)</h2>
              <p className="text-[11px] text-slate-400">Automated endpoint neutralization &amp; threat mitigation</p>
            </div>
            <span className="text-[11px] bg-purple-950/60 text-purple-300 border border-purple-500/30 px-2 py-0.5 rounded font-mono font-semibold">
              99.2% Mitigated
            </span>
          </div>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={threatTrends}>
                <defs>
                  <linearGradient id="colorThreats" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#8056F5" stopOpacity={0.45}/>
                    <stop offset="95%" stopColor="#8056F5" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <XAxis dataKey="day" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: "#0b1021", borderColor: "#282d4d", borderRadius: "10px", fontSize: "11px" }} />
                <Area type="monotone" dataKey="threats" stroke="#8056F5" strokeWidth={2.5} fillOpacity={1} fill="url(#colorThreats)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Severity Distribution */}
        <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">Vulnerabilities by Severity</h2>
            <p className="text-[11px] text-slate-400 mb-4">Active inventory exposure metrics</p>
            <div className="h-44 w-full flex items-center justify-center">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={severityData} dataKey="count" nameKey="name" cx="50%" cy="50%" innerRadius={42} outerRadius={68} paddingAngle={4}>
                    {severityData.map((entry: { name: string; count: number; color: string }, index: number) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#1e293b", fontSize: "11px" }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs pt-3 border-t border-slate-800">
            {severityData.map((item: { name: string; count: number; color: string }) => (
              <div key={item.name} className="flex items-center space-x-2">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: item.color }}></span>
                <span className="text-slate-400">{item.name}:</span>
                <span className="font-semibold text-slate-200">{item.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Incidents Table */}
      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">Recent Security Incidents</h2>
            <p className="text-[11px] text-slate-400">High priority investigations logged in CyberGuard SOC</p>
          </div>
          {onNavigate && (
            <button
              onClick={() => onNavigate("incident-response")}
              className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center space-x-1"
            >
              <span>View All Incidents</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 uppercase font-mono text-[10px] border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-4">Incident Code</th>
                <th className="py-2.5 px-4">Title</th>
                <th className="py-2.5 px-4">Severity</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-4">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {stats?.recent_incidents?.length ? (
                stats.recent_incidents.map((inc) => (
                  <tr key={inc.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 px-4 font-mono font-medium text-cyan-400">{inc.code}</td>
                    <td className="py-3 px-4 text-slate-200 font-medium">{inc.title}</td>
                    <td className="py-3 px-4">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                        inc.severity === "Critical" ? "bg-red-950 text-red-400 border border-red-800/40" :
                        inc.severity === "High" ? "bg-orange-950 text-orange-400 border border-orange-800/40" :
                        "bg-yellow-950 text-yellow-400 border border-yellow-800/40"
                      }`}>
                        {inc.severity}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <span className="text-slate-300">{inc.status}</span>
                    </td>
                    <td className="py-3 px-4 text-slate-400 font-mono text-[11px]">
                      {new Date(inc.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-slate-500">
                    No security incidents detected.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
