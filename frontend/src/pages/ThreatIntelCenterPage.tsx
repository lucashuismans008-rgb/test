import React, { useEffect, useState } from "react";
import { Database, RefreshCw, Upload, AlertCircle, CheckCircle, Filter } from "lucide-react";
import { api } from "../services/api";

interface IOC {
  id: number;
  indicator_type: string;
  value: string;
  threat_type: string;
  confidence: number;
  severity: string;
  source: string;
  first_seen: string;
  last_seen: string;
  expiration: string | null;
  notes: string | null;
}

const severityColor: Record<string, string> = {
  CRITICAL: "text-red-400",
  HIGH:     "text-orange-400",
  MEDIUM:   "text-yellow-400",
  LOW:      "text-blue-400",
};

export const ThreatIntelCenterPage: React.FC = () => {
  const [iocs, setIocs] = useState<IOC[]>([]);
  const [loading, setLoading] = useState(true);
  const [filterType, setFilterType] = useState("");
  const [search, setSearch] = useState("");
  const [showIngestModal, setShowIngestModal] = useState(false);
  const [bulkText, setBulkText] = useState("");
  const [ingestResult, setIngestResult] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const r = await api.get("/threat-intel/");
      setIocs(r.data || []);
    } catch {/* noop */} finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  const filtered = iocs.filter(i => {
    if (filterType && i.indicator_type !== filterType) return false;
    if (search && !i.value.toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  });

  const bulkIngest = async () => {
    const lines = bulkText.split("\n").map(l => l.trim()).filter(Boolean);
    if (!lines.length) return;
    let created = 0;
    for (const line of lines) {
      const [value, type = "ip", threat_type = "IOC"] = line.split(",").map(s => s.trim());
      try {
        await api.post("/threat-intel/", { indicator_type: type, value, threat_type, confidence: 75, severity: "MEDIUM", source: "Bulk Ingest" });
        created++;
      } catch {/* skip dup */}
    }
    setIngestResult(`Ingested ${created} of ${lines.length} IOCs (duplicates skipped)`);
    setShowIngestModal(false);
    setBulkText("");
    load();
  };

  const expiringCount = iocs.filter(i => {
    if (!i.expiration) return false;
    const diff = new Date(i.expiration).getTime() - Date.now();
    return diff > 0 && diff < 7 * 86400000;
  }).length;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-xl bg-blue-500/10 border border-blue-500/30 flex items-center justify-center">
            <Database className="w-5 h-5 text-blue-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-100">Threat Intelligence Center</h1>
            <p className="text-xs text-slate-400">Advanced IOC management, feeds and auto-correlation</p>
          </div>
        </div>
        <div className="flex items-center space-x-2">
          <button onClick={() => setShowIngestModal(true)}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 rounded-lg text-xs text-white font-medium border border-cyan-500 transition-colors">
            <Upload className="w-3.5 h-3.5" /><span>Bulk Ingest</span>
          </button>
          <button onClick={load} className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded-lg text-xs text-slate-300 border border-slate-700 transition-colors">
            <RefreshCw className="w-3.5 h-3.5" /><span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-2xl font-bold text-cyan-400">{iocs.length}</div>
          <div className="text-xs text-slate-400 mt-1">Total IOCs</div>
        </div>
        {["ip","domain","hash","url"].map(t => (
          <div key={t} className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div className="text-2xl font-bold text-blue-400">{iocs.filter(i => i.indicator_type === t).length}</div>
            <div className="text-xs text-slate-400 mt-1 capitalize">{t} indicators</div>
          </div>
        ))}
        {expiringCount > 0 && (
          <div className="bg-slate-900 border border-yellow-500/30 rounded-xl p-4">
            <div className="text-2xl font-bold text-yellow-400">{expiringCount}</div>
            <div className="text-xs text-yellow-400/70 mt-1">Expiring &lt;7 days</div>
          </div>
        )}
      </div>

      {ingestResult && (
        <div className="flex items-center space-x-2 p-3 bg-green-500/10 border border-green-500/30 rounded-xl text-sm text-green-400">
          <CheckCircle className="w-4 h-4 shrink-0" />
          <span>{ingestResult}</span>
          <button onClick={() => setIngestResult(null)} className="ml-auto text-green-400/50 hover:text-green-400">×</button>
        </div>
      )}

      {/* IOC Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl">
        <div className="p-4 border-b border-slate-800 flex items-center space-x-3 flex-wrap gap-2">
          <Filter className="w-4 h-4 text-slate-400" />
          <select value={filterType} onChange={e => setFilterType(e.target.value)}
            className="bg-slate-800 border border-slate-700 rounded-lg text-xs text-slate-300 px-2 py-1.5">
            <option value="">All Types</option>
            {["ip","domain","hash","url"].map(t => <option key={t} value={t}>{t.toUpperCase()}</option>)}
          </select>
          <input value={search} onChange={e => setSearch(e.target.value)}
            placeholder="Search IOC value…"
            className="bg-slate-800 border border-slate-700 rounded-lg text-xs text-slate-300 px-3 py-1.5 w-48 placeholder-slate-500" />
          <span className="text-xs text-slate-500 ml-auto">{filtered.length} results</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead><tr className="border-b border-slate-800">
              {["Type","Value","Threat Type","Confidence","Severity","Source","First Seen","Expiry"].map(h => (
                <th key={h} className="px-4 py-3 text-left text-slate-500 font-medium">{h}</th>
              ))}
            </tr></thead>
            <tbody className="divide-y divide-slate-800">
              {loading ? (
                <tr><td colSpan={8} className="p-8 text-center text-slate-500">Loading IOCs…</td></tr>
              ) : filtered.length === 0 ? (
                <tr><td colSpan={8} className="p-8 text-center text-slate-500">No threat indicators found.</td></tr>
              ) : filtered.map(ioc => (
                <tr key={ioc.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-3">
                    <span className="text-[10px] font-bold px-2 py-0.5 rounded bg-blue-500/10 border border-blue-500/30 text-blue-400 uppercase">{ioc.indicator_type}</span>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300 max-w-[200px] truncate">{ioc.value}</td>
                  <td className="px-4 py-3 text-slate-400">{ioc.threat_type}</td>
                  <td className="px-4 py-3">
                    <div className="flex items-center space-x-1.5">
                      <div className="w-12 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                        <div className="h-full bg-cyan-500 rounded-full" style={{width:`${ioc.confidence}%`}} />
                      </div>
                      <span className="text-slate-300">{ioc.confidence}%</span>
                    </div>
                  </td>
                  <td className={`px-4 py-3 font-bold ${severityColor[ioc.severity.toUpperCase()] ?? "text-slate-400"}`}>{ioc.severity}</td>
                  <td className="px-4 py-3 text-slate-400">{ioc.source}</td>
                  <td className="px-4 py-3 text-slate-500">{ioc.first_seen ? new Date(ioc.first_seen).toLocaleDateString() : "—"}</td>
                  <td className="px-4 py-3 text-slate-500">
                    {ioc.expiration ? (
                      <span className={new Date(ioc.expiration) < new Date() ? "text-red-400" : "text-slate-400"}>
                        {new Date(ioc.expiration).toLocaleDateString()}
                      </span>
                    ) : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Bulk Ingest Modal */}
      {showIngestModal && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-slate-900 border border-slate-700 rounded-xl p-6 w-[480px]">
            <h3 className="text-sm font-bold text-slate-100 mb-2">Bulk IOC Ingest</h3>
            <p className="text-xs text-slate-400 mb-4">One per line: <code className="text-cyan-400">value, type, threat_type</code><br/>
              Example: <code className="text-slate-300">192.168.1.1, ip, C2 Beaconing</code><br/>
              Duplicates are automatically skipped.</p>
            <textarea value={bulkText} onChange={e => setBulkText(e.target.value)}
              placeholder="Paste IOCs here…"
              className="w-full h-40 bg-slate-800 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200 placeholder-slate-500 font-mono" />
            <div className="flex space-x-2 mt-4">
              <button onClick={bulkIngest}
                className="flex-1 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium py-2 rounded-lg transition-colors">Ingest</button>
              <button onClick={() => setShowIngestModal(false)}
                className="flex-1 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs py-2 rounded-lg transition-colors">Cancel</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
