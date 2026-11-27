import React from "react";
import { Shield, CheckCircle2, AlertOctagon, FileCheck, ExternalLink, Lock, Cpu, Globe, Laptop } from "lucide-react";

export const SecurityCenterPage: React.FC<{ onNavigate?: (tab: string) => void }> = ({ onNavigate }) => {
  const domains = [
    { title: "Identity & Access (IAM)", status: "Optimal", score: 95, icon: Lock, desc: "Argon2 password hashing & TOTP multi-factor active" },
    { title: "Endpoint Protection", status: "Secure", score: 92, icon: Laptop, desc: "Windows Defender real-time & Firewall policies active" },
    { title: "Edge & Web Exposure", status: "Attention Needed", score: 78, icon: Globe, desc: "HSTS & CSP headers missing on selected public endpoints" },
    { title: "Threat Feeds & Telemetry", status: "Operational", score: 98, icon: Cpu, desc: "AbuseIPDB and MITRE ATT&CK correlation synced" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 border-b border-slate-800 gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
            <span>CyberGuard Security Center</span>
            <span className="text-[10px] bg-blue-950 text-blue-400 border border-blue-800/50 px-2 py-0.5 rounded font-mono">
              DEFENSE MATRIX
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Global security posture assessment, compliance standards, and defensive baseline audits.
          </p>
        </div>
        {onNavigate && (
          <button
            onClick={() => onNavigate("security-reports")}
            className="flex items-center space-x-2 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium transition-colors self-start sm:self-auto"
          >
            <FileCheck className="w-3.5 h-3.5" />
            <span>Generate Executive Report</span>
          </button>
        )}
      </div>

      {/* Domain Controls Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {domains.map((dom) => {
          const Icon = dom.icon;
          return (
            <div key={dom.title} className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl flex items-start space-x-4">
              <div className="p-3 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 shrink-0">
                <Icon className="w-6 h-6" />
              </div>
              <div className="flex-1">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-200">{dom.title}</h3>
                  <span className={`text-[10px] font-bold px-2 py-0.5 rounded ${
                    dom.score >= 90 ? "bg-emerald-950 text-emerald-400 border border-emerald-800/40" : "bg-amber-950 text-amber-400 border border-amber-800/40"
                  }`}>
                    {dom.score}% Score
                  </span>
                </div>
                <p className="text-xs text-slate-400 mt-1">{dom.desc}</p>
                <div className="w-full bg-slate-950 h-1.5 rounded-full mt-3 overflow-hidden">
                  <div className="bg-cyan-400 h-full rounded-full" style={{ width: `${dom.score}%` }}></div>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Compliance Baseline Table */}
      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
        <h2 className="text-sm font-semibold text-slate-200 mb-1">Defense Baseline Controls (CIS & NIST Guidelines)</h2>
        <p className="text-[11px] text-slate-400 mb-4">Real-time status of mandatory security safeguards</p>
        
        <div className="space-y-2.5">
          {[
            { control: "Strict SSRF Validation & Scope Protection", status: "Enforced", detail: "Private, loopback and link-local ranges blocked on all active tests." },
            { control: "Argon2 Password Hashing & Salt Verification", status: "Enforced", detail: "Cryptographically secure memory-hard password storage." },
            { control: "Windows Defender Real-Time Protection", status: "Active", detail: "Workstation endpoint reporting active anti-malware engine." },
            { control: "DNS Rebinding & Host Header Restrictions", status: "Protected", detail: "Target validation prevents DNS spoofing during automated audits." },
            { control: "HTTP Strict Transport Security (HSTS)", status: "Review Recommended", detail: "Public portal requires 1-year max-age HSTS policy." },
          ].map((item, idx) => (
            <div key={idx} className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80 flex items-center justify-between text-xs">
              <div className="flex items-center space-x-3">
                <CheckCircle2 className={`w-4 h-4 shrink-0 ${item.status === 'Review Recommended' ? 'text-amber-400' : 'text-emerald-400'}`} />
                <div>
                  <div className="font-medium text-slate-200">{item.control}</div>
                  <div className="text-[11px] text-slate-400">{item.detail}</div>
                </div>
              </div>
              <span className={`px-2 py-0.5 rounded text-[10px] font-semibold shrink-0 ${
                item.status === 'Review Recommended' ? 'bg-amber-950 text-amber-400 border border-amber-800/40' : 'bg-emerald-950 text-emerald-400 border border-emerald-800/40'
              }`}>
                {item.status}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
