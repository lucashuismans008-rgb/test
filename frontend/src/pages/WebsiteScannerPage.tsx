import React, { useState } from "react";
import { Globe, Shield, Play, AlertTriangle, CheckCircle, Lock, ArrowRight, Clock } from "lucide-react";
import { api } from "../services/api";
import { ScanResult } from "../types";

export const WebsiteScannerPage: React.FC = () => {
  const [target, setTarget] = useState("https://example.com");
  const [authorized, setAuthorized] = useState(true);
  const [loading, setLoading] = useState(false);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authorized) {
      setError("You must confirm authorization before scanning any target.");
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const res = await api.runWebsiteScan(target, authorized);
      setScanResult(res);
    } catch (err: any) {
      setError(err.message || "Scan failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="pb-4 border-b border-slate-800">
        <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
          <span>Website Security Scanner</span>
          <span className="text-[10px] bg-cyan-950 text-cyan-400 border border-cyan-800/50 px-2 py-0.5 rounded font-mono">
            SAFE AUDIT ENGINE
          </span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Non-destructive assessment of TLS/SSL certificates, HTTP defense headers, cookies, and sensitive disclosures.
        </p>
      </div>

      {/* Scan Input Form */}
      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
        <form onSubmit={handleScan} className="space-y-4">
          <div className="flex flex-col sm:flex-row items-center gap-3">
            <div className="relative flex-1 w-full">
              <Globe className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="https://example.com"
                className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500/50"
                required
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="w-full sm:w-auto px-5 py-2 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white rounded-lg text-xs font-semibold flex items-center justify-center space-x-2 transition-all shadow-lg shadow-cyan-500/20 shrink-0"
            >
              {loading ? (
                <>
                  <div className="w-3.5 h-3.5 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                  <span>Running Safe Audit...</span>
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5" />
                  <span>Execute Security Scan</span>
                </>
              )}
            </button>
          </div>

          <div className="flex items-center space-x-2 text-xs text-slate-400">
            <input
              type="checkbox"
              id="authCheck"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="rounded bg-slate-950 border-slate-700 text-cyan-500 focus:ring-0"
            />
            <label htmlFor="authCheck" className="cursor-pointer">
              I confirm that I own or have explicit authorization to assess this domain. (SSRF safeguards apply).
            </label>
          </div>

          {error && (
            <div className="p-3 rounded-lg bg-red-950/40 border border-red-800/50 text-red-400 text-xs flex items-center space-x-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}
        </form>
      </div>

      {/* Results View */}
      {scanResult && (
        <div className="space-y-6">
          {/* Score & Summary Card */}
          <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl flex flex-col sm:flex-row items-center justify-between gap-6">
            <div className="space-y-1 text-center sm:text-left">
              <div className="text-xs text-slate-400 font-mono">Target: {scanResult.target}</div>
              <div className="text-xs text-slate-400 font-mono">Resolved IP: {scanResult.resolved_ip || "N/A"}</div>
              <div className="text-sm font-semibold text-slate-200 mt-2">
                Discovered {scanResult.findings.length} Security Finding{scanResult.findings.length === 1 ? "" : "s"}
              </div>
            </div>
            <div className="flex items-center space-x-4">
              <div className="text-right">
                <div className="text-[11px] text-slate-400 uppercase tracking-wider font-medium">Security Score</div>
                <div className={`text-4xl font-extrabold ${
                  scanResult.score >= 80 ? "text-emerald-400" : scanResult.score >= 50 ? "text-amber-400" : "text-red-400"
                }`}>
                  {scanResult.score} / 100
                </div>
              </div>
            </div>
          </div>

          {/* TLS Details */}
          {scanResult.tls_info && scanResult.tls_info.version && (
            <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
              <h3 className="text-sm font-semibold text-slate-200 flex items-center space-x-2 mb-3">
                <Lock className="w-4 h-4 text-cyan-400" />
                <span>TLS/SSL Certificate Details</span>
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
                <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
                  <div className="text-slate-500 text-[10px]">TLS VERSION</div>
                  <div className="text-cyan-400 font-bold mt-1">{scanResult.tls_info.version}</div>
                </div>
                <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
                  <div className="text-slate-500 text-[10px]">CIPHER SUITE</div>
                  <div className="text-slate-200 truncate mt-1">{scanResult.tls_info.cipher}</div>
                </div>
                <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
                  <div className="text-slate-500 text-[10px]">ISSUER</div>
                  <div className="text-slate-200 truncate mt-1">
                    {scanResult.tls_info.issuer?.organizationName || scanResult.tls_info.issuer?.commonName || "Trusted CA"}
                  </div>
                </div>
                <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
                  <div className="text-slate-500 text-[10px]">EXPIRATION</div>
                  <div className="text-emerald-400 mt-1">{scanResult.tls_info.notAfter || "Valid"}</div>
                </div>
              </div>
            </div>
          )}

          {/* Discovered Findings Cards */}
          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-slate-200">Discovered Security Findings</h3>
            {scanResult.findings.length === 0 ? (
              <div className="p-6 rounded-xl bg-slate-900/60 border border-slate-800 text-center text-slate-400 text-xs">
                No vulnerabilities or header weaknesses identified. The target conforms to strict security policies.
              </div>
            ) : (
              scanResult.findings.map((f, idx) => (
                <div key={idx} className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-md space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-200 text-xs">{f.title}</span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      f.severity === "Critical" ? "bg-red-950 text-red-400 border border-red-800/40" :
                      f.severity === "High" ? "bg-orange-950 text-orange-400 border border-orange-800/40" :
                      f.severity === "Medium" ? "bg-amber-950 text-amber-400 border border-amber-800/40" :
                      "bg-blue-950 text-blue-400 border border-blue-800/40"
                    }`}>
                      {f.severity}
                    </span>
                  </div>
                  <div className="text-slate-400 text-[11px]">{f.explanation}</div>
                  {f.evidence && (
                    <div className="p-2 rounded bg-slate-950 font-mono text-[10px] text-slate-300 border border-slate-800">
                      Evidence: {f.evidence}
                    </div>
                  )}
                  {f.remediation && (
                    <div className="text-[11px] text-cyan-400 flex items-start space-x-1">
                      <span className="font-semibold">Remediation:</span>
                      <span>{f.remediation}</span>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
};
