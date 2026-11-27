import React, { useEffect, useState } from "react";
import { Eye, Shield, Users, AlertTriangle, RefreshCw, CheckCircle, XCircle, Plus } from "lucide-react";
import { api } from "../services/api";

interface ZTDevice {
  id: number;
  device_fingerprint: string;
  hostname: string | null;
  ip_address: string | null;
  os_name: string | null;
  trust_score: number;
  trust_level: string;
  is_compliant: boolean;
  last_verified: string;
}

interface ZTSession {
  id: number;
  user_email: string;
  ip_address: string | null;
  risk_score: number;
  risk_factors: string[];
  mfa_verified: boolean;
  is_revoked: boolean;
  created_at: string;
}

interface ZTPolicy {
  id: number;
  name: string;
  description: string | null;
  min_trust_score: number;
  require_mfa: boolean;
  is_active: boolean;
  created_at: string;
}

const trustColor = (level: string) => {
  if (level === "TRUSTED") return "text-green-400 bg-green-500/10 border-green-500/30";
  if (level === "CONDITIONAL") return "text-yellow-400 bg-yellow-500/10 border-yellow-500/30";
  return "text-red-400 bg-red-500/10 border-red-500/30";
};

const riskColor = (score: number) => {
  if (score >= 70) return "text-red-400";
  if (score >= 40) return "text-yellow-400";
  return "text-green-400";
};

export const ZeroTrustPage: React.FC = () => {
  const [devices, setDevices] = useState<ZTDevice[]>([]);
  const [sessions, setSessions] = useState<ZTSession[]>([]);
  const [policies, setPolicies] = useState<ZTPolicy[]>([]);
  const [tab, setTab] = useState<"devices" | "sessions" | "policies">("devices");
  const [loading, setLoading] = useState(true);
  const [showPolicyModal, setShowPolicyModal] = useState(false);
  const [policyName, setPolicyName] = useState("");
  const [minTrust, setMinTrust] = useState(60);
  const [requireMfa, setRequireMfa] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [d, s, p] = await Promise.all([
        api.get("/zero-trust/devices"),
        api.get("/zero-trust/sessions"),
        api.get("/zero-trust/policies"),
      ]);
      setDevices(d.data || []);
      setSessions(s.data || []);
      setPolicies(p.data || []);
    } catch {/* noop */} finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  const revokeSession = async (id: number) => {
    if (!confirm("Revoke this session? The user will be logged out immediately.")) return;
    try {
      await api.post(`/zero-trust/sessions/${id}/revoke?reason=Manual+revocation+by+administrator`);
      load();
    } catch (e: any) {
      alert(e?.response?.data?.detail ?? "Failed to revoke session");
    }
  };

  const createPolicy = async () => {
    if (!policyName.trim()) return;
    try {
      await api.post("/zero-trust/policies", { name: policyName, min_trust_score: minTrust, require_mfa: requireMfa });
      setShowPolicyModal(false);
      setPolicyName("");
      load();
    } catch (e: any) {
      alert(e?.response?.data?.detail ?? "Failed to create policy");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-xl bg-purple-500/10 border border-purple-500/30 flex items-center justify-center">
            <Eye className="w-5 h-5 text-purple-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-100">Zero Trust Engine</h1>
            <p className="text-xs text-slate-400">Continuous device and session trust evaluation</p>
          </div>
        </div>
        <button onClick={load} className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded-lg text-xs text-slate-300 border border-slate-700 transition-colors">
          <RefreshCw className="w-3.5 h-3.5" /><span>Refresh</span>
        </button>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-3 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-2xl font-bold text-green-400">{devices.filter(d => d.trust_level === "TRUSTED").length}</div>
          <div className="text-xs text-slate-400 mt-1">Trusted Devices</div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-2xl font-bold text-red-400">{sessions.filter(s => s.risk_score >= 50).length}</div>
          <div className="text-xs text-slate-400 mt-1">High-Risk Sessions</div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-2xl font-bold text-cyan-400">{policies.filter(p => p.is_active).length}</div>
          <div className="text-xs text-slate-400 mt-1">Active Policies</div>
        </div>
      </div>

      {/* Tabs */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl">
        <div className="flex border-b border-slate-800">
          {(["devices","sessions","policies"] as const).map(t => (
            <button key={t} onClick={() => setTab(t)}
              className={`px-6 py-3 text-xs font-medium capitalize transition-colors border-b-2 ${tab === t ? "border-cyan-500 text-cyan-400" : "border-transparent text-slate-400 hover:text-slate-200"}`}>
              {t}
            </button>
          ))}
        </div>

        {loading ? (
          <div className="p-8 text-center text-slate-500 text-sm">Loading…</div>
        ) : tab === "devices" ? (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead><tr className="border-b border-slate-800">
                {["Fingerprint","Hostname","IP","OS","Trust Score","Trust Level","Compliant","Last Verified"].map(h => (
                  <th key={h} className="px-4 py-3 text-left text-slate-500 font-medium">{h}</th>
                ))}
              </tr></thead>
              <tbody className="divide-y divide-slate-800">
                {devices.length === 0 ? (
                  <tr><td colSpan={8} className="p-8 text-center text-slate-500">No devices registered. Register devices via the API.</td></tr>
                ) : devices.map(d => (
                  <tr key={d.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-mono text-slate-300">{d.device_fingerprint.substring(0,16)}…</td>
                    <td className="px-4 py-3 text-slate-300">{d.hostname ?? "—"}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">{d.ip_address ?? "—"}</td>
                    <td className="px-4 py-3 text-slate-400">{d.os_name ?? "—"}</td>
                    <td className="px-4 py-3">
                      <div className="flex items-center space-x-2">
                        <div className="w-16 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                          <div className="h-full bg-cyan-500 rounded-full" style={{width:`${d.trust_score}%`}} />
                        </div>
                        <span className="text-slate-300">{d.trust_score}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${trustColor(d.trust_level)}`}>{d.trust_level}</span>
                    </td>
                    <td className="px-4 py-3">
                      {d.is_compliant ? <CheckCircle className="w-4 h-4 text-green-400" /> : <XCircle className="w-4 h-4 text-red-400" />}
                    </td>
                    <td className="px-4 py-3 text-slate-500">{new Date(d.last_verified).toLocaleDateString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : tab === "sessions" ? (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead><tr className="border-b border-slate-800">
                {["User","IP","Risk Score","MFA","Risk Factors","Created","Action"].map(h => (
                  <th key={h} className="px-4 py-3 text-left text-slate-500 font-medium">{h}</th>
                ))}
              </tr></thead>
              <tbody className="divide-y divide-slate-800">
                {sessions.length === 0 ? (
                  <tr><td colSpan={7} className="p-8 text-center text-slate-500">No active sessions tracked yet.</td></tr>
                ) : sessions.map(s => (
                  <tr key={s.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 text-slate-300">{s.user_email}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">{s.ip_address ?? "—"}</td>
                    <td className="px-4 py-3 font-bold">
                      <span className={riskColor(s.risk_score)}>{s.risk_score}</span>
                    </td>
                    <td className="px-4 py-3">
                      {s.mfa_verified ? <CheckCircle className="w-4 h-4 text-green-400" /> : <XCircle className="w-4 h-4 text-red-400" />}
                    </td>
                    <td className="px-4 py-3 text-slate-400">{(s.risk_factors ?? []).join(", ") || "—"}</td>
                    <td className="px-4 py-3 text-slate-500">{new Date(s.created_at).toLocaleDateString()}</td>
                    <td className="px-4 py-3">
                      {!s.is_revoked && (
                        <button onClick={() => revokeSession(s.id)}
                          className="px-2 py-1 bg-red-500/10 hover:bg-red-500/20 border border-red-500/30 text-red-400 rounded text-[10px] font-bold transition-colors">
                          Revoke
                        </button>
                      )}
                      {s.is_revoked && <span className="text-slate-500 text-[10px]">Revoked</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-4">
            <div className="flex justify-end mb-4">
              <button onClick={() => setShowPolicyModal(true)}
                className="flex items-center space-x-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 rounded-lg text-xs text-white font-medium transition-colors">
                <Plus className="w-3.5 h-3.5" /><span>New Policy</span>
              </button>
            </div>
            <div className="space-y-3">
              {policies.length === 0 ? (
                <div className="text-center text-slate-500 text-sm py-8">No access policies configured.</div>
              ) : policies.map(p => (
                <div key={p.id} className="bg-slate-800/50 border border-slate-700 rounded-xl p-4">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-sm font-semibold text-slate-200">{p.name}</div>
                      <div className="text-xs text-slate-400 mt-0.5">{p.description ?? "No description"}</div>
                    </div>
                    <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${p.is_active ? "text-green-400 bg-green-500/10 border-green-500/30" : "text-slate-500 bg-slate-800 border-slate-700"}`}>
                      {p.is_active ? "ACTIVE" : "INACTIVE"}
                    </span>
                  </div>
                  <div className="flex items-center space-x-4 mt-3 text-xs text-slate-400">
                    <span>Min Trust: <strong className="text-cyan-400">{p.min_trust_score}</strong></span>
                    <span>Require MFA: <strong className={p.require_mfa ? "text-green-400" : "text-red-400"}>{p.require_mfa ? "Yes" : "No"}</strong></span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Policy modal */}
      {showPolicyModal && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-slate-900 border border-slate-700 rounded-xl p-6 w-96">
            <h3 className="text-sm font-bold text-slate-100 mb-4">Create Access Policy</h3>
            <div className="space-y-3">
              <input value={policyName} onChange={e => setPolicyName(e.target.value)}
                placeholder="Policy name…"
                className="w-full bg-slate-800 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200 placeholder-slate-500" />
              <div className="flex items-center space-x-3">
                <label className="text-xs text-slate-400 w-32">Min Trust Score:</label>
                <input type="number" min={0} max={100} value={minTrust} onChange={e => setMinTrust(Number(e.target.value))}
                  className="w-20 bg-slate-800 border border-slate-700 rounded-lg px-2 py-1 text-sm text-slate-200" />
              </div>
              <div className="flex items-center space-x-3">
                <label className="text-xs text-slate-400 w-32">Require MFA:</label>
                <input type="checkbox" checked={requireMfa} onChange={e => setRequireMfa(e.target.checked)}
                  className="w-4 h-4" />
              </div>
            </div>
            <div className="flex space-x-2 mt-6">
              <button onClick={createPolicy}
                className="flex-1 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium py-2 rounded-lg transition-colors">Create</button>
              <button onClick={() => setShowPolicyModal(false)}
                className="flex-1 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs py-2 rounded-lg transition-colors">Cancel</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
