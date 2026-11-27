import React, { useState, useEffect } from "react";
import { Globe, Plus, RefreshCw, AlertTriangle, X, Zap, BarChart3 } from "lucide-react";
import { api } from "../services/api";

interface Asset {
  id: number;
  name: string;
  type: string;
  target: string;
  criticality: string;
  exposure_score: number;
  risk_score: number;
  discovered_services: Array<{ port: number; service: string; banner?: string }>;
  certificate_info: { valid_to?: string; issuer?: string; subject?: string } | null;
  scope_confirmed: boolean;
  authorized_by: string;
  last_scanned: string | null;
  created_at: string;
}

interface ChangeLog {
  id: number;
  asset_id: number;
  change_type: string;
  old_value: string;
  new_value: string;
  risk_impact: string;
  detected_at: string;
}

interface ExposureSummary {
  total_assets: number;
  high_exposure_count: number;
  mission_critical_count: number;
  average_exposure_score: number;
  total_changes_detected: number;
}

const CRIT_COLORS: Record<string, string> = {
  "Mission-Critical": "text-red-400 bg-red-500/10 border-red-500/30",
  "High": "text-orange-400 bg-orange-500/10 border-orange-500/30",
  "Medium": "text-yellow-400 bg-yellow-500/10 border-yellow-500/30",
  "Low": "text-blue-400 bg-blue-500/10 border-blue-500/30",
};

const CHANGE_COLORS: Record<string, string> = {
  PORT_OPENED: "text-orange-400",
  PORT_CLOSED: "text-green-400",
  CERT_RENEWED: "text-cyan-400",
  CERT_EXPIRING: "text-red-400",
  DNS_CHANGED: "text-yellow-400",
};

function ExposureBar({ score }: { score: number }) {
  const color = score >= 70 ? "bg-red-500" : score >= 40 ? "bg-yellow-500" : "bg-green-500";
  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 h-1.5 bg-slate-700 rounded-full overflow-hidden">
        <div className={`h-full ${color} rounded-full`} style={{ width: `${Math.min(100, score)}%` }} />
      </div>
      <span className="text-xs text-slate-300 w-6">{Math.round(score)}</span>
    </div>
  );
}

export const AttackSurfacePage: React.FC = () => {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [changes, setChanges] = useState<ChangeLog[]>([]);
  const [summary, setSummary] = useState<ExposureSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<"inventory" | "changes">("inventory");
  const [showModal, setShowModal] = useState(false);
  const [scanning, setScanningId] = useState<number | null>(null);
  const [error, setError] = useState("");
  const [form, setForm] = useState({ name: "", target: "", type: "website", criticality: "Medium", scope_confirmed: false });

  const loadAll = async () => {
    setLoading(true);
    try {
      const [inv, chg, exp] = await Promise.all([
        api.getAsmInventory(),
        api.getAsmChanges(),
        api.getExposureSummary()
      ]);
      setAssets(inv);
      setChanges(chg);
      setSummary(exp);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load");
    } finally {
      setLoading(false);
    }
  };

  const registerAsset = async () => {
    if (!form.name.trim() || !form.target.trim() || !form.scope_confirmed) return;
    try {
      await api.registerAsmAsset({ ...form });
      setShowModal(false);
      setForm({ name: "", target: "", type: "website", criticality: "Medium", scope_confirmed: false });
      loadAll();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Registration failed");
    }
  };

  const runDiscovery = async (id: number) => {
    setScanningId(id);
    try {
      await api.runAssetDiscovery(id);
      loadAll();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Discovery failed");
    } finally {
      setScanningId(null);
    }
  };

  useEffect(() => { loadAll(); }, []);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <Globe className="w-5 h-5 text-cyan-400" />
            Attack Surface Management
          </h1>
          <p className="text-slate-400 text-sm mt-1">Monitor authorized assets, discover exposure, and detect surface changes.</p>
        </div>
        <button onClick={() => setShowModal(true)} className="flex items-center gap-2 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-sm font-medium transition-colors">
          <Plus className="w-4 h-4" /> Register Asset
        </button>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/30 text-red-400 text-sm px-4 py-3 rounded-lg flex items-center gap-2">
          <AlertTriangle className="w-4 h-4" /> {error}
          <button onClick={() => setError("")} className="ml-auto"><X className="w-4 h-4" /></button>
        </div>
      )}

      {/* Summary KPIs */}
      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          {[
            { label: "Total Assets", value: summary.total_assets, color: "text-slate-200" },
            { label: "High Exposure", value: summary.high_exposure_count, color: "text-orange-400" },
            { label: "Mission Critical", value: summary.mission_critical_count, color: "text-red-400" },
            { label: "Avg Exposure Score", value: `${summary.average_exposure_score}/100`, color: "text-yellow-400" },
            { label: "Changes Detected", value: summary.total_changes_detected, color: "text-cyan-400" },
          ].map((kpi, i) => (
            <div key={i} className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
              <p className="text-xs text-slate-400">{kpi.label}</p>
              <p className={`text-2xl font-bold mt-1 ${kpi.color}`}>{kpi.value}</p>
            </div>
          ))}
        </div>
      )}

      {/* Tabs */}
      <div className="flex gap-1 bg-slate-900/50 border border-slate-800 p-1 rounded-lg w-fit">
        {(["inventory", "changes"] as const).map(tab => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className={`px-4 py-1.5 rounded-md text-xs font-medium transition-colors capitalize ${activeTab === tab ? "bg-cyan-600 text-white" : "text-slate-400 hover:text-slate-200"}`}
          >
            {tab === "inventory" ? `Asset Inventory (${assets.length})` : `Change Log (${changes.length})`}
          </button>
        ))}
      </div>

      {/* Inventory Table */}
      {activeTab === "inventory" && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden">
          {loading ? (
            <div className="flex items-center justify-center h-40 text-slate-400 text-sm">
              <RefreshCw className="w-4 h-4 mr-2 animate-spin" /> Loading inventory...
            </div>
          ) : assets.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-40 text-slate-500 text-sm gap-2">
              <Globe className="w-8 h-8 opacity-40" />
              <p>No assets registered. Register your first authorized asset.</p>
            </div>
          ) : (
            <table className="w-full">
              <thead>
                <tr className="border-b border-slate-800 text-left">
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Asset</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Type</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Criticality</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Exposure</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Services</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Last Scanned</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {assets.map(asset => (
                  <tr key={asset.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="px-4 py-3">
                      <p className="text-sm font-medium text-slate-200">{asset.name}</p>
                      <p className="text-xs text-slate-500 font-mono">{asset.target}</p>
                    </td>
                    <td className="px-4 py-3">
                      <span className="text-xs text-slate-400 uppercase">{asset.type}</span>
                    </td>
                    <td className="px-4 py-3">
                      <span className={`text-xs font-semibold px-2 py-0.5 rounded border ${CRIT_COLORS[asset.criticality] || CRIT_COLORS.Medium}`}>
                        {asset.criticality}
                      </span>
                    </td>
                    <td className="px-4 py-3 w-32">
                      <ExposureBar score={asset.exposure_score} />
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {asset.discovered_services.length > 0
                        ? asset.discovered_services.map(s => `${s.port}/${s.service}`).join(", ")
                        : "—"}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-500">
                      {asset.last_scanned ? new Date(asset.last_scanned).toLocaleDateString() : "Never"}
                    </td>
                    <td className="px-4 py-3">
                      <button
                        onClick={() => runDiscovery(asset.id)}
                        disabled={scanning === asset.id}
                        className="flex items-center gap-1.5 text-xs px-2.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-cyan-400 rounded-lg transition-colors disabled:opacity-50"
                      >
                        {scanning === asset.id ? <RefreshCw className="w-3 h-3 animate-spin" /> : <Zap className="w-3 h-3" />}
                        {scanning === asset.id ? "Scanning..." : "Discover"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* Change Log Table */}
      {activeTab === "changes" && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden">
          {changes.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-40 text-slate-500 text-sm gap-2">
              <BarChart3 className="w-8 h-8 opacity-40" />
              <p>No change events detected yet. Run discovery to start monitoring.</p>
            </div>
          ) : (
            <table className="w-full">
              <thead>
                <tr className="border-b border-slate-800 text-left">
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Change Type</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Asset ID</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Old Value</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">New Value</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Risk Impact</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Detected</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {changes.map(c => (
                  <tr key={c.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="px-4 py-3">
                      <span className={`text-xs font-semibold ${CHANGE_COLORS[c.change_type] || "text-slate-400"}`}>{c.change_type}</span>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">Asset #{c.asset_id}</td>
                    <td className="px-4 py-3 text-xs text-slate-500 font-mono">{c.old_value || "—"}</td>
                    <td className="px-4 py-3 text-xs text-slate-300 font-mono">{c.new_value || "—"}</td>
                    <td className="px-4 py-3 text-xs text-slate-400">{c.risk_impact}</td>
                    <td className="px-4 py-3 text-xs text-slate-500">{new Date(c.detected_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* Register Asset Modal */}
      {showModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-md p-6">
            <div className="flex items-center justify-between mb-5">
              <h3 className="text-base font-bold text-slate-100">Register Asset</h3>
              <button onClick={() => setShowModal(false)} className="text-slate-400 hover:text-slate-200"><X className="w-5 h-5" /></button>
            </div>
            <div className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Asset Name *</label>
                <input value={form.name} onChange={e => setForm(p => ({ ...p, name: e.target.value }))} placeholder="e.g., Production Web App" className="w-full bg-slate-800 border border-slate-700 text-slate-200 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-cyan-500" />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Target (URL or IP) *</label>
                <input value={form.target} onChange={e => setForm(p => ({ ...p, target: e.target.value }))} placeholder="e.g., example.com or 93.184.216.34" className="w-full bg-slate-800 border border-slate-700 text-slate-200 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-cyan-500" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Type</label>
                  <select value={form.type} onChange={e => setForm(p => ({ ...p, type: e.target.value }))} className="w-full bg-slate-800 border border-slate-700 text-slate-200 rounded-lg px-3 py-2 text-sm">
                    <option value="website">Website</option>
                    <option value="ip">IP Address</option>
                    <option value="domain">Domain</option>
                    <option value="network">Network</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Criticality</label>
                  <select value={form.criticality} onChange={e => setForm(p => ({ ...p, criticality: e.target.value }))} className="w-full bg-slate-800 border border-slate-700 text-slate-200 rounded-lg px-3 py-2 text-sm">
                    <option value="Low">Low</option>
                    <option value="Medium">Medium</option>
                    <option value="High">High</option>
                    <option value="Mission-Critical">Mission-Critical</option>
                  </select>
                </div>
              </div>
              <div className="flex items-start gap-3 bg-amber-500/5 border border-amber-500/20 rounded-lg p-3">
                <input type="checkbox" id="scope" checked={form.scope_confirmed} onChange={e => setForm(p => ({ ...p, scope_confirmed: e.target.checked }))} className="mt-0.5 accent-cyan-500" />
                <label htmlFor="scope" className="text-xs text-amber-300">
                  I confirm I am authorized to monitor this asset and it is within our approved scope. Active discovery will probe this target.
                </label>
              </div>
            </div>
            <div className="flex gap-3 mt-6">
              <button onClick={() => setShowModal(false)} className="flex-1 px-4 py-2 border border-slate-700 text-slate-300 rounded-lg text-sm hover:bg-slate-800 transition-colors">Cancel</button>
              <button onClick={registerAsset} disabled={!form.scope_confirmed || !form.name.trim() || !form.target.trim()} className="flex-1 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-lg text-sm font-medium transition-colors">Register & Discover</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
