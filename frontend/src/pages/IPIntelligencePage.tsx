import React, { useState } from "react";
import { Network, Search, Globe, ShieldCheck, AlertTriangle } from "lucide-react";
import { api } from "../services/api";

export const IPIntelligencePage: React.FC = () => {
  const [ip, setIp] = useState("8.8.8.8");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.lookupIP(ip);
      setResult(res);
    } catch (err: any) {
      setError(err.message || "IP analysis failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-800">
        <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
          <span>IP Intelligence & Reputation</span>
          <span className="text-[10px] bg-cyan-950 text-cyan-400 border border-cyan-800/50 px-2 py-0.5 rounded font-mono">
            GEO & REPUTATION
          </span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Investigate public and private IP addresses, reverse DNS (PTR), autonomous system (ASN), and threat intelligence history.
        </p>
      </div>

      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
        <form onSubmit={handleLookup} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Network className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              placeholder="e.g. 1.1.1.1 or 8.8.8.8"
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500/50"
              required
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="px-5 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-semibold flex items-center justify-center space-x-2 transition-colors shadow-lg shadow-cyan-500/20 shrink-0"
          >
            <Search className="w-3.5 h-3.5" />
            <span>{loading ? "Investigating..." : "Analyze IP"}</span>
          </button>
        </form>

        {error && (
          <div className="mt-3 p-3 rounded-lg bg-red-950/40 border border-red-800/50 text-red-400 text-xs flex items-center space-x-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {result && (
        <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div>
              <span className="text-xs text-slate-400 font-mono">Investigated IP:</span>
              <span className="ml-2 font-bold text-cyan-400 text-sm font-mono">{result.ip}</span>
            </div>
            <span className="text-xs bg-slate-950 text-slate-300 border border-slate-800 px-2 py-0.5 rounded font-mono">
              {result.version} • {result.is_private ? "Private Network" : "Public Network"}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-slate-500 text-[10px]">REVERSE DNS (PTR)</div>
              <div className="text-slate-200 truncate mt-1">{result.reverse_dns || "No PTR Record"}</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-slate-500 text-[10px]">COUNTRY / REGION</div>
              <div className="text-slate-200 truncate mt-1">
                {result.geolocation?.country || "Global"}, {result.geolocation?.city || "N/A"}
              </div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-slate-500 text-[10px]">ASN & ORGANIZATION</div>
              <div className="text-slate-200 truncate mt-1">
                {result.geolocation?.asn || "AS0"} - {result.geolocation?.org || "Unknown"}
              </div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-slate-500 text-[10px]">THREAT REPUTATION</div>
              <div className="text-emerald-400 font-bold mt-1">
                {result.geolocation?.reputation || "Clean / Verified"}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
