import React, { useState, useEffect } from "react";
import { Zap, Shield, CheckCircle, XCircle, Clock, AlertTriangle, RefreshCw, X, ChevronRight } from "lucide-react";
import { api } from "../services/api";

interface Playbook {
  id: number;
  name: string;
  description: string;
  trigger_type: string;
  action_type: string;
  requires_approval: boolean;
  is_active: boolean;
  created_at: string;
}

interface Execution {
  id: number;
  playbook_id: number | null;
  incident_id: number | null;
  playbook_name: string;
  action_type: string;
  target_entity: string;
  status: string;
  recommended_reason: string;
  approved_by: string | null;
  execution_result: string | null;
  can_rollback: boolean;
  is_rolled_back: boolean;
  created_at: string;
  executed_at: string | null;
}

interface RecommendResult {
  trigger_type: string;
  priority?: string;
  execution_id: number | null;
  playbook: { id: number; name: string; action_type: string; requires_approval: boolean } | null;
  target_entity?: string;
  recommended_reason: string;
  status: string;
  note: string;
  message?: string;
}

const STATUS_ICONS: Record<string, React.ReactNode> = {
  PENDING_APPROVAL: <Clock className="w-4 h-4 text-yellow-400" />,
  APPROVED: <CheckCircle className="w-4 h-4 text-green-400" />,
  EXECUTED: <CheckCircle className="w-4 h-4 text-emerald-400" />,
  REJECTED: <XCircle className="w-4 h-4 text-red-400" />,
  ROLLED_BACK: <RefreshCw className="w-4 h-4 text-slate-400" />,
};

const STATUS_COLORS: Record<string, string> = {
  PENDING_APPROVAL: "text-yellow-400 bg-yellow-500/10 border-yellow-500/30",
  APPROVED: "text-green-400 bg-green-500/10 border-green-500/30",
  EXECUTED: "text-emerald-400 bg-emerald-500/10 border-emerald-500/30",
  REJECTED: "text-red-400 bg-red-500/10 border-red-500/30",
  ROLLED_BACK: "text-slate-400 bg-slate-700/30 border-slate-600/30",
};

export const SoarPage: React.FC = () => {
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [executions, setExecutions] = useState<Execution[]>([]);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<"playbooks" | "pending" | "history" | "recommend">("playbooks");
  const [recommendInput, setRecommendInput] = useState("");
  const [targetEntity, setTargetEntity] = useState("");
  const [recommendResult, setRecommendResult] = useState<RecommendResult | null>(null);
  const [recommending, setRecommending] = useState(false);
  const [actionLoading, setActionLoading] = useState<number | null>(null);
  const [error, setError] = useState("");

  const loadAll = async () => {
    setLoading(true);
    try {
      const [pb, ex] = await Promise.all([api.listPlaybooks(), api.listExecutions()]);
      setPlaybooks(pb);
      setExecutions(ex);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load");
    } finally {
      setLoading(false);
    }
  };

  const recommend = async () => {
    if (!recommendInput.trim()) return;
    setRecommending(true);
    setRecommendResult(null);
    try {
      const result = await api.recommendResponse({
        description: recommendInput,
        ...(targetEntity.trim() ? { target_entity: targetEntity.trim() } : {})
      } as { description: string });
      setRecommendResult(result);
      loadAll();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Recommendation failed");
    } finally {
      setRecommending(false);
    }
  };

  const approve = async (id: number) => {
    setActionLoading(id);
    try {
      await api.approveExecution(id);
      loadAll();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Approval failed — ensure you have Owner or Administrator role");
    } finally {
      setActionLoading(null);
    }
  };

  const reject = async (id: number) => {
    setActionLoading(id);
    try {
      await api.rejectExecution(id, "Rejected by security analyst after review.");
      loadAll();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Rejection failed");
    } finally {
      setActionLoading(null);
    }
  };

  const rollback = async (id: number) => {
    setActionLoading(id);
    try {
      await api.rollbackExecution(id);
      loadAll();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Rollback failed");
    } finally {
      setActionLoading(null);
    }
  };

  useEffect(() => { loadAll(); }, []);

  const pending = executions.filter(e => e.status === "PENDING_APPROVAL");
  const executedCount = executions.filter(e => e.status === "APPROVED" || e.status === "EXECUTED").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <Zap className="w-5 h-5 text-cyan-400" />
            Automated Response Engine (SOAR)
          </h1>
          <p className="text-slate-400 text-sm mt-1">Incident classification, response playbooks, approval-gated containment, and rollback.</p>
        </div>
        <div className="bg-amber-500/10 border border-amber-500/30 text-amber-400 text-xs px-3 py-2 rounded-lg flex items-center gap-2 shrink-0">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          Recommendation-Only Mode — Explicit Admin Approval Required
        </div>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/30 text-red-400 text-sm px-4 py-3 rounded-lg flex items-center gap-2">
          <AlertTriangle className="w-4 h-4" /> {error}
          <button onClick={() => setError("")} className="ml-auto"><X className="w-4 h-4" /></button>
        </div>
      )}

      {/* Stats */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          { label: "Active Playbooks", value: playbooks.filter(p => p.is_active).length, color: "text-cyan-400" },
          { label: "Pending Approvals", value: pending.length, color: "text-yellow-400" },
          { label: "Total Executions", value: executions.length, color: "text-slate-200" },
          { label: "Approved / Executed", value: executedCount, color: "text-green-400" },
        ].map((s, i) => (
          <div key={i} className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
            <p className="text-xs text-slate-400">{s.label}</p>
            <p className={`text-2xl font-bold mt-1 ${s.color}`}>{s.value}</p>
          </div>
        ))}
      </div>

      {/* Tabs */}
      <div className="flex gap-1 bg-slate-900/50 border border-slate-800 p-1 rounded-lg w-fit flex-wrap">
        {(["playbooks", "pending", "history", "recommend"] as const).map(tab => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className={`px-4 py-1.5 rounded-md text-xs font-medium transition-colors capitalize ${activeTab === tab ? "bg-cyan-600 text-white" : "text-slate-400 hover:text-slate-200"}`}
          >
            {tab === "pending" ? `Pending (${pending.length})` : tab === "recommend" ? "Recommend Response" : tab.charAt(0).toUpperCase() + tab.slice(1)}
          </button>
        ))}
      </div>

      {/* Playbooks Tab */}
      {activeTab === "playbooks" && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden">
          {loading ? (
            <div className="flex items-center justify-center h-40 text-slate-400 text-sm">
              <RefreshCw className="w-4 h-4 mr-2 animate-spin" /> Loading...
            </div>
          ) : playbooks.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-40 text-slate-500 text-sm gap-2">
              <Shield className="w-8 h-8 opacity-40" />
              <p>No playbooks defined.</p>
            </div>
          ) : (
            <table className="w-full">
              <thead>
                <tr className="border-b border-slate-800 text-left">
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Playbook</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Trigger</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Action</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Requires Approval</th>
                  <th className="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {playbooks.map(pb => (
                  <tr key={pb.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="px-4 py-3">
                      <p className="text-sm font-medium text-slate-200">{pb.name}</p>
                      <p className="text-xs text-slate-500 mt-0.5">{pb.description}</p>
                    </td>
                    <td className="px-4 py-3 text-xs font-mono text-cyan-400">{pb.trigger_type}</td>
                    <td className="px-4 py-3 text-xs text-slate-300">{pb.action_type}</td>
                    <td className="px-4 py-3">
                      {pb.requires_approval ? (
                        <span className="text-xs text-amber-400 bg-amber-500/10 border border-amber-500/30 px-2 py-0.5 rounded">Required</span>
                      ) : (
                        <span className="text-xs text-green-400">Auto</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <span className={`text-xs px-2 py-0.5 rounded border font-semibold ${pb.is_active ? "text-green-400 bg-green-500/10 border-green-500/30" : "text-slate-500 border-slate-700"}`}>
                        {pb.is_active ? "Active" : "Inactive"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* Pending Approvals */}
      {activeTab === "pending" && (
        <div className="space-y-4">
          {pending.length === 0 ? (
            <div className="bg-slate-900/90 border border-slate-800 rounded-xl flex flex-col items-center justify-center h-40 text-slate-500 text-sm gap-2">
              <CheckCircle className="w-8 h-8 opacity-40 text-green-400" />
              <p>No pending approvals. All recommendations have been reviewed.</p>
            </div>
          ) : pending.map(ex => (
            <div key={ex.id} className="bg-slate-900/90 border border-yellow-500/20 rounded-xl p-5">
              <div className="flex items-start justify-between gap-4">
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-2 flex-wrap">
                    <Clock className="w-4 h-4 text-yellow-400" />
                    <span className="text-xs font-semibold text-yellow-400">PENDING APPROVAL</span>
                    <span className="text-xs font-bold text-slate-200">{ex.playbook_name}</span>
                    <span className="text-xs font-mono text-cyan-400">[{ex.action_type}] → {ex.target_entity}</span>
                  </div>
                  <p className="text-sm text-slate-300 mb-2">{ex.recommended_reason}</p>
                  <p className="text-xs text-slate-500">Execution #{ex.id} · {new Date(ex.created_at).toLocaleString()}</p>
                  {ex.can_rollback && <p className="text-xs text-cyan-400 mt-1">✓ Rollback supported after execution</p>}
                </div>
                <div className="flex gap-2 shrink-0">
                  <button
                    onClick={() => reject(ex.id)}
                    disabled={actionLoading === ex.id}
                    className="px-3 py-1.5 bg-red-500/10 hover:bg-red-500/20 text-red-400 border border-red-500/30 rounded-lg text-xs font-medium transition-colors disabled:opacity-50"
                  >
                    Reject
                  </button>
                  <button
                    onClick={() => approve(ex.id)}
                    disabled={actionLoading === ex.id}
                    className="px-3 py-1.5 bg-green-500/10 hover:bg-green-500/20 text-green-400 border border-green-500/30 rounded-lg text-xs font-medium transition-colors disabled:opacity-50"
                  >
                    {actionLoading === ex.id ? "Processing..." : "Approve & Execute"}
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* History Tab */}
      {activeTab === "history" && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden">
          {executions.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-40 text-slate-500 text-sm gap-2">
              <Clock className="w-8 h-8 opacity-40" />
              <p>No execution history yet.</p>
            </div>
          ) : (
            <div className="divide-y divide-slate-800">
              {executions.map(ex => (
                <div key={ex.id} className="px-5 py-4 flex items-start gap-4">
                  <div className="mt-0.5">{STATUS_ICONS[ex.status] || <Clock className="w-4 h-4 text-slate-400" />}</div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1 flex-wrap">
                      <span className={`text-xs font-semibold px-2 py-0.5 rounded border ${STATUS_COLORS[ex.status] || "text-slate-400 border-slate-700"}`}>
                        {ex.status.replace(/_/g, " ")}
                      </span>
                      <span className="text-xs font-semibold text-slate-200">{ex.playbook_name}</span>
                      <span className="text-xs font-mono text-cyan-400">{ex.target_entity}</span>
                    </div>
                    <p className="text-xs text-slate-400 line-clamp-2">{ex.execution_result || ex.recommended_reason}</p>
                    <p className="text-xs text-slate-600 mt-1">
                      {new Date(ex.created_at).toLocaleString()}
                      {ex.approved_by ? ` · Reviewed by ${ex.approved_by}` : ""}
                    </p>
                  </div>
                  {(ex.status === "APPROVED" || ex.status === "EXECUTED") && ex.can_rollback && !ex.is_rolled_back && (
                    <button
                      onClick={() => rollback(ex.id)}
                      disabled={actionLoading === ex.id}
                      className="text-xs px-2.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg transition-colors shrink-0"
                    >
                      Rollback
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Recommend Tab */}
      {activeTab === "recommend" && (
        <div className="space-y-4">
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-200">Classify Event & Recommend Playbook</h3>
            <input
              value={targetEntity}
              onChange={e => setTargetEntity(e.target.value)}
              placeholder="Target Host / IP (optional, e.g., WIN-SEC-WORKSTATION-01 or 198.51.100.45)"
              className="w-full bg-slate-800 border border-slate-700 text-slate-200 rounded-lg px-3 py-2 text-xs focus:outline-none focus:border-cyan-500"
            />
            <textarea
              value={recommendInput}
              onChange={e => setRecommendInput(e.target.value)}
              placeholder="Describe the incident or threat scenario (e.g., 'Suspicious PowerShell commands detected on WORKSTATION-07, possible ransomware behavior with encrypted files...')"
              rows={4}
              className="w-full bg-slate-800 border border-slate-700 text-slate-200 rounded-lg px-3 py-2.5 text-sm focus:outline-none focus:border-cyan-500 resize-none"
            />
            <button
              onClick={recommend}
              disabled={recommending || !recommendInput.trim()}
              className="flex items-center gap-2 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-lg text-sm font-medium transition-colors"
            >
              {recommending ? <><RefreshCw className="w-4 h-4 animate-spin" /> Analyzing...</> : <><Zap className="w-4 h-4" /> Get Response Recommendation</>}
            </button>
          </div>

          {recommendResult && (
            <div className="bg-slate-900/90 border border-cyan-500/20 rounded-xl p-5 space-y-4">
              <div className="flex items-center gap-2">
                <ChevronRight className="w-4 h-4 text-cyan-400" />
                <span className="text-sm font-semibold text-slate-200">Recommendation Result</span>
                {recommendResult.priority && (
                  <span className="text-xs px-2 py-0.5 rounded bg-red-500/10 text-red-400 border border-red-500/30">
                    {recommendResult.priority}
                  </span>
                )}
              </div>
              <div className="bg-slate-800/60 rounded-lg p-4">
                <div className="flex items-center gap-2 mb-2">
                  <span className="text-xs font-mono text-cyan-400">{recommendResult.trigger_type}</span>
                  <span className={`text-xs px-2 py-0.5 rounded border font-semibold ${STATUS_COLORS[recommendResult.status] || "text-slate-400 border-slate-700"}`}>
                    {recommendResult.status}
                  </span>
                </div>
                {recommendResult.playbook ? (
                  <p className="text-xs text-slate-300 mb-2">
                    Playbook: <span className="font-semibold text-slate-100">{recommendResult.playbook.name}</span> (Action: {recommendResult.playbook.action_type})
                  </p>
                ) : (
                  <p className="text-xs text-slate-400 mb-2">{recommendResult.message}</p>
                )}
                <p className="text-xs text-slate-400 mb-3">{recommendResult.recommended_reason}</p>
              </div>
              <div className="bg-amber-500/5 border border-amber-500/20 rounded-lg p-3 text-xs text-amber-300">
                ⚠️ {recommendResult.note}
              </div>
              {recommendResult.execution_id && (
                <p className="text-xs text-slate-500">Execution #{recommendResult.execution_id} created. Review it in the Pending Approvals tab.</p>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
