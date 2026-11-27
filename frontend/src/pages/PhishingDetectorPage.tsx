import React, { useState } from "react";
import { Fish, Search, AlertTriangle, ShieldCheck, Mail, Globe, ArrowRight } from "lucide-react";
import { api } from "../services/api";

export const PhishingDetectorPage: React.FC = () => {
  const [tab, setTab] = useState<"url" | "email">("url");
  const [content, setContent] = useState("http://secure-login-verify-account.bank.evil-domain.top/update");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<any>(null);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await api.analyzePhishing(content, tab);
      setResult(res.analysis);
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
          <span>Phishing & Social Engineering Detector</span>
          <span className="text-[10px] bg-red-950 text-red-400 border border-red-800/50 px-2 py-0.5 rounded font-mono">
            URL & EMAIL TRIAGE
          </span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Detect typosquatting, deceptive domain structures, homograph lures, and social engineering urgency in URLs and emails.
        </p>
      </div>

      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-4">
        {/* Toggle between URL and Email */}
        <div className="flex space-x-2 border-b border-slate-800 pb-3">
          <button
            onClick={() => setTab("url")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center space-x-1.5 transition-colors ${
              tab === "url" ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Globe className="w-3.5 h-3.5" />
            <span>URL Phishing Inspection</span>
          </button>
          <button
            onClick={() => setTab("email")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center space-x-1.5 transition-colors ${
              tab === "email" ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Mail className="w-3.5 h-3.5" />
            <span>Email Body & Header Analysis</span>
          </button>
        </div>

        <form onSubmit={handleAnalyze} className="space-y-3">
          {tab === "url" ? (
            <div>
              <label className="text-[11px] text-slate-400 block mb-1">Target URL for Inspection</label>
              <input
                type="text"
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder="https://suspicious-login-portal.com"
                className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500/50"
                required
              />
            </div>
          ) : (
            <div>
              <label className="text-[11px] text-slate-400 block mb-1">Paste Suspicious Email Body or Headers</label>
              <textarea
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder="Dear user, immediate action required. Your account is suspended..."
                className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-xs text-slate-200 font-mono h-28 focus:outline-none focus:border-cyan-500/50"
                required
              />
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={loading}
              className="px-5 py-2 bg-gradient-to-r from-red-600 to-amber-600 hover:from-red-500 hover:to-amber-500 text-white rounded-lg text-xs font-semibold shadow-lg shadow-red-500/20"
            >
              {loading ? "Evaluating Threat..." : "Detect Phishing Indicators"}
            </button>
          </div>
        </form>
      </div>

      {result && (
        <div className="space-y-4">
          <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl flex items-center justify-between">
            <div>
              <div className="text-xs text-slate-400">Risk Assessment Result</div>
              <div className="text-sm font-semibold text-slate-200 mt-1">{result.summary}</div>
            </div>
            <div className="text-right">
              <div className="text-[10px] text-slate-400 uppercase font-bold">Phishing Risk Score</div>
              <div className={`text-3xl font-black ${
                result.risk_score >= 60 ? "text-red-400" : result.risk_score >= 30 ? "text-amber-400" : "text-emerald-400"
              }`}>
                {result.risk_score} / 100
              </div>
            </div>
          </div>

          <div className="space-y-2">
            <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">Identified Indicators</h3>
            {result.indicators?.map((ind: any, idx: number) => (
              <div key={idx} className="p-3 rounded-lg bg-slate-900/90 border border-slate-800 text-xs flex items-start space-x-3">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-slate-200">{ind.type}</div>
                  <div className="text-slate-400 text-[11px] mt-0.5">{ind.detail}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
