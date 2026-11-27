import React, { useState } from "react";
import { Dna, Search, CheckCircle, AlertTriangle, ShieldCheck } from "lucide-react";
import { api } from "../services/api";

export const DomainIntelligencePage: React.FC = () => {
  const [domain, setDomain] = useState("example.com");
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState<any>(null);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await api.lookupDomain(domain);
      setData(res);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-800">
        <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
          <span>Domain & DNS Intelligence</span>
          <span className="text-[10px] bg-cyan-950 text-cyan-400 border border-cyan-800/50 px-2 py-0.5 rounded font-mono">
            DNS & MAIL SECURITY
          </span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Investigate DNS records (A, AAAA, MX, NS, TXT, SOA), email spoofing defense (SPF, DMARC), and domain risk.
        </p>
      </div>

      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
        <form onSubmit={handleLookup} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Dna className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="e.g. example.com"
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
            <span>{loading ? "Resolving DNS..." : "Analyze Domain"}</span>
          </button>
        </form>
      </div>

      {data && (
        <div className="space-y-4">
          {/* SPF & DMARC Overview */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-md">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-semibold text-slate-200">Sender Policy Framework (SPF)</span>
                <span className={`text-[10px] font-bold px-2 py-0.5 rounded ${
                  data.spf ? "bg-emerald-950 text-emerald-400 border border-emerald-800/40" : "bg-red-950 text-red-400 border border-red-800/40"
                }`}>
                  {data.spf ? "Configured" : "Missing"}
                </span>
              </div>
              <div className="p-2.5 rounded bg-slate-950 font-mono text-[11px] text-slate-300 border border-slate-800 break-all">
                {data.spf || "No v=spf1 TXT record found."}
              </div>
            </div>

            <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-md">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-semibold text-slate-200">DMARC Policy Enforcement</span>
                <span className={`text-[10px] font-bold px-2 py-0.5 rounded ${
                  data.dmarc ? "bg-emerald-950 text-emerald-400 border border-emerald-800/40" : "bg-red-950 text-red-400 border border-red-800/40"
                }`}>
                  {data.dmarc ? "Configured" : "Missing"}
                </span>
              </div>
              <div className="p-2.5 rounded bg-slate-950 font-mono text-[11px] text-slate-300 border border-slate-800 break-all">
                {data.dmarc || "No _dmarc TXT record found."}
              </div>
            </div>
          </div>

          {/* DNS Records Table */}
          <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
            <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider mb-3">Published DNS Records</h3>
            <div className="space-y-3 font-mono text-xs">
              {Object.entries(data.records || {}).map(([rtype, records]: [string, any]) => (
                <div key={rtype} className="p-3 bg-slate-950 rounded-lg border border-slate-800">
                  <div className="text-cyan-400 font-bold mb-1">{rtype} Records ({records.length})</div>
                  {records.length > 0 ? (
                    <ul className="list-disc list-inside text-slate-300 space-y-0.5 text-[11px]">
                      {records.map((r: string, idx: number) => (
                        <li key={idx} className="truncate">{r}</li>
                      ))}
                    </ul>
                  ) : (
                    <div className="text-slate-600 text-[11px]">No records published.</div>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
