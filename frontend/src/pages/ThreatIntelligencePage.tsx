import React, { useState, useEffect } from "react";
import { Radar, Search, Plus, Download, ShieldAlert, CheckCircle } from "lucide-react";
import { api } from "../services/api";
import { ThreatIndicator } from "../types";

export const ThreatIntelligencePage: React.FC = () => {
  const [indicators, setIndicators] = useState<ThreatIndicator[]>([]);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(false);
  const [showAddModal, setShowAddModal] = useState(false);
  const [newIoc, setNewIoc] = useState({
    indicator_type: "ip",
    value: "",
    threat_type: "C2 Beaconing",
    confidence: 85,
    severity: "High",
    notes: ""
  });

  const fetchIocs = async () => {
    setLoading(true);
    try {
      const data = await api.listThreatIndicators(search);
      setIndicators(data);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIocs();
  }, [search]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.addThreatIndicator(newIoc);
      setShowAddModal(false);
      setNewIoc({ indicator_type: "ip", value: "", threat_type: "C2 Beaconing", confidence: 85, severity: "High", notes: "" });
      fetchIocs();
    } catch (e) {
      console.error(e);
    }
  };

  const handleExportStix = async () => {
    try {
      const bundle = await api.getStixBundle();
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `cyberguard_stix_bundle_${Date.now()}.json`;
      a.click();
    } catch (e) {
      console.error(e);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 border-b border-slate-800 gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
            <span>Threat Intelligence Feeds</span>
            <span className="text-[10px] bg-red-950 text-red-400 border border-red-800/50 px-2 py-0.5 rounded font-mono">
              STIX 2.1 COMPATIBLE
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Centralized repository of malicious IP indicators, C2 domains, ransomware hashes, and phishing artifacts.
          </p>
        </div>
        <div className="flex items-center space-x-2 self-start sm:self-auto">
          <button
            onClick={handleExportStix}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-medium transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export STIX 2.1</span>
          </button>
          <button
            onClick={() => setShowAddModal(true)}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium transition-colors shadow-lg shadow-cyan-500/20"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Submit Indicator</span>
          </button>
        </div>
      </div>

      <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 flex items-center justify-between gap-4">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search threat indicators by IP, domain or hash..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500/50"
          />
        </div>
      </div>

      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-950/60 text-slate-400 uppercase font-mono text-[10px] border-b border-slate-800">
            <tr>
              <th className="py-2.5 px-4">Type</th>
              <th className="py-2.5 px-4">Indicator Value</th>
              <th className="py-2.5 px-4">Threat Classification</th>
              <th className="py-2.5 px-4">Confidence</th>
              <th className="py-2.5 px-4">Severity</th>
              <th className="py-2.5 px-4">Source Feed</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60 font-mono">
            {indicators.map((ioc) => (
              <tr key={ioc.id} className="hover:bg-slate-800/30 transition-colors">
                <td className="py-3 px-4">
                  <span className="uppercase text-cyan-400 font-bold text-[11px]">{ioc.indicator_type}</span>
                </td>
                <td className="py-3 px-4 text-slate-200 font-bold max-w-sm truncate">{ioc.value}</td>
                <td className="py-3 px-4 text-slate-300 font-sans">{ioc.threat_type}</td>
                <td className="py-3 px-4">
                  <div className="flex items-center space-x-1.5">
                    <div className="w-16 bg-slate-950 h-1.5 rounded-full overflow-hidden">
                      <div className="bg-cyan-400 h-full rounded-full" style={{ width: `${ioc.confidence}%` }}></div>
                    </div>
                    <span className="text-[10px] text-slate-400">{ioc.confidence}%</span>
                  </div>
                </td>
                <td className="py-3 px-4 font-sans">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                    ioc.severity === "Critical" ? "bg-red-950 text-red-400 border border-red-800/40" :
                    ioc.severity === "High" ? "bg-orange-950 text-orange-400 border border-orange-800/40" :
                    "bg-yellow-950 text-yellow-400 border border-yellow-800/40"
                  }`}>
                    {ioc.severity}
                  </span>
                </td>
                <td className="py-3 px-4 text-slate-400 text-[11px] font-sans">{ioc.source}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {showAddModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-md w-full p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <span className="font-bold text-slate-200 text-sm">Submit Threat Indicator</span>
              <button onClick={() => setShowAddModal(false)} className="text-slate-400 hover:text-slate-200 text-xs">✕</button>
            </div>
            <form onSubmit={handleCreate} className="space-y-3 text-xs">
              <div>
                <label className="text-slate-400 block mb-1">Indicator Type</label>
                <select
                  value={newIoc.indicator_type}
                  onChange={(e) => setNewIoc({ ...newIoc, indicator_type: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200"
                >
                  <option value="ip">IP Address</option>
                  <option value="domain">Domain</option>
                  <option value="hash">File Hash (SHA-256)</option>
                  <option value="url">Malicious URL</option>
                </select>
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Indicator Value</label>
                <input
                  type="text"
                  value={newIoc.value}
                  onChange={(e) => setNewIoc({ ...newIoc, value: e.target.value })}
                  placeholder="e.g. 198.51.100.45"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200"
                  required
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Threat Type / Classification</label>
                <input
                  type="text"
                  value={newIoc.threat_type}
                  onChange={(e) => setNewIoc({ ...newIoc, threat_type: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200"
                  required
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Analyst Notes</label>
                <textarea
                  value={newIoc.notes}
                  onChange={(e) => setNewIoc({ ...newIoc, notes: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 h-20"
                />
              </div>
              <button
                type="submit"
                className="w-full py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg font-semibold"
              >
                Add Indicator
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
