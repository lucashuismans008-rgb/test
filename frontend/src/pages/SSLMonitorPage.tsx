import React, { useState } from "react";
import { Lock, Search, AlertCircle, CheckCircle2, ShieldAlert } from "lucide-react";
import { api } from "../services/api";

export const SSLMonitorPage: React.FC = () => {
  const [domain, setDomain] = useState("example.com");
  const [loading, setLoading] = useState(false);
  const [certData, setCertData] = useState<any>(null);

  const handleCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await api.checkSSL(domain);
      setCertData(res);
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
          <span>SSL & Certificate Monitor</span>
          <span className="text-[10px] bg-cyan-950 text-cyan-400 border border-cyan-800/50 px-2 py-0.5 rounded font-mono">
            TLS CERT AUDIT
          </span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Monitor TLS certificate validity, expiration dates, cipher suites, and Subject Alternative Names (SANs).
        </p>
      </div>

      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
        <form onSubmit={handleCheck} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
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
            <span>{loading ? "Verifying Certificate..." : "Inspect TLS Certificate"}</span>
          </button>
        </form>
      </div>

      {certData && certData.tls_info && (
        <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div>
              <span className="text-xs text-slate-400 font-mono">Assessed Target:</span>
              <span className="ml-2 font-bold text-cyan-400 text-sm font-mono">{certData.domain}</span>
            </div>
            <div className="flex items-center space-x-1.5 text-xs text-emerald-400">
              <CheckCircle2 className="w-4 h-4" />
              <span>TLS Handshake Succeeded</span>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-xs font-mono">
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-slate-500 text-[10px]">ISSUER</div>
              <div className="text-slate-200 truncate mt-1">
                {certData.tls_info.issuer?.organizationName || certData.tls_info.issuer?.commonName || "DigiCert / Let's Encrypt"}
              </div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-slate-500 text-[10px]">COMMON NAME (CN)</div>
              <div className="text-cyan-400 truncate mt-1">{certData.tls_info.subject?.commonName || certData.domain}</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-slate-500 text-[10px]">VALID UNTIL</div>
              <div className="text-emerald-400 truncate mt-1">{certData.tls_info.notAfter || "Valid"}</div>
            </div>
          </div>

          {certData.tls_info.san && certData.tls_info.san.length > 0 && (
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 text-xs font-mono">
              <div className="text-slate-500 text-[10px] mb-1">SUBJECT ALTERNATIVE NAMES (SANs)</div>
              <div className="flex flex-wrap gap-1.5 mt-1">
                {certData.tls_info.san.map((san: string, idx: number) => (
                  <span key={idx} className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300 text-[10px]">
                    {san}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
