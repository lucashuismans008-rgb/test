import React, { useState, useEffect } from "react";
import { Search, Plus, ChevronRight, Shield, AlertTriangle, CheckCircle, Clock, RefreshCw, X } from "lucide-react";
import { api } from "../services/api";

interface ThreatHunt {
  id: number;
  title: string;
  hypothesis: string;
  status: string;
  target_type: string;
  confidence: string;
  findings_count: number;
  summary: string | null;
  created_by: string;
  created_at: string;
}

interface HuntDetail extends ThreatHunt {
  timeline: Array<{
    id: number;
    event_category: string;
    entity_key: string;
    entity_value: string;
    evidence: string;
    confidence_level: string;
    confidence_score: number;
    timestamp: string;
  }>;
  graph_relationships: Array<{ source: string; target: string; relation: string }>;
}

const CONFIDENCE_COLORS: Record<string, string> = {
  CONFIRMED: "text-red-400 bg-red-500/10 border-red-500/30",
  HIGH: "text-orange-400 bg-orange-500/10 border-orange-500/30",
  MEDIUM: "text-yellow-400 bg-yellow-500/10 border-yellow-500/30",
  LOW: "text-blue-400 bg-blue-500/10 border-blue-500/30",
};

const getConfidenceBadge = (conf: string) =>
  CONFIDENCE_COLORS[(conf || "LOW").toUpperCase()] || CONFIDENCE_COLORS.LOW;

const getStatusBadge = (st: string) =>
  STATUS_COLORS[(st || "ACTIVE").toUpperCase()] || STATUS_COLORS.ACTIVE;

const STATUS_COLORS: Record<string, string> = {
  ACTIVE: "text-cyan-400 bg-cyan-500/10 border-cyan-500/30",
  COMPLETED: "text-green-400 bg-green-500/10 border-green-500/30",
  ARCHIVED: "text-slate-400 bg-slate-700/30 border-slate-600/30",
};

export const ThreatHuntingPage: React.FC = () => {
  const [hunts, setHunts] = useState<ThreatHunt[]>([]);
  const [selectedHunt, setSelectedHunt] = useState<HuntDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [showModal, setShowModal] = useState(false);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState("");
  const [form, setForm] = useState({ title: "", hypothesis: "", target_entity: "" });

  const fetchHunts = async () => {
    setLoading(true);
    try {
      const data = await api.listThreatHunts();
      setHunts(data);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load");
    } finally {
      setLoading(false);
    }
  };

  const openHunt = async (id: number) => {
    setDetailLoading(true);
    try {
      const data = await api.getThreatHunt(id);
      setSelectedHunt(data);
    } catch {
      setError("Failed to load hunt details");
    } finally {
      setDetailLoading(false);
    }
  };

  const createHunt = async () => {
    if (!form.title.trim() || !form.hypothesis.trim()) return;
    setCreating(true);
    try {
      await api.createThreatHunt(form);
      setShowModal(false);
      setForm({ title: "", hypothesis: "", target_entity: "" });
      fetchHunts();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to create hunt");
    } finally {
      setCreating(false);
    }
  };

  const updateStatus = async (id: number, status: string) => {
    try {
      await api.updateThreatHunt(id, { status });
      if (selectedHunt?.id === id) setSelectedHunt(prev => prev ? { ...prev, status } : null);
      setHunts(prev => prev.map(h => h.id === id ? { ...h, status } : h));
    } catch {
      setError("Failed to update status");
    }
  };

  useEffect(() => { fetchHunts(); }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <Search className="w-5 h-5 text-cyan-400" />
            Advanced Threat Hunting
          </h1>
          <p className="text-slate-400 text-sm mt-1">Correlate telemetry, investigate hypotheses, and map attack chains.</p>
        </div>
        <button
          onClick={() => setShowModal(true)}
          className="flex items-center gap-2 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-sm font-medium transition-colors"
        >
          <Plus className="w-4 h-4" /> Launch New Hunt
        </button>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/30 text-red-400 text-sm px-4 py-3 rounded-lg flex items-center gap-2">
          <AlertTriangle className="w-4 h-4" /> {error}
          <button onClick={() => setError("")} className="ml-auto"><X className="w-4 h-4" /></button>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-5 gap-6">
        {/* Hunt List */}
        <div className="xl:col-span-2 bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-200">Investigations ({hunts.length})</span>
            <button onClick={fetchHunts} className="text-slate-400 hover:text-cyan-400">
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
          {loading ? (
            <div className="flex items-center justify-center h-40 text-slate-400 text-sm">
              <RefreshCw className="w-4 h-4 mr-2 animate-spin" /> Loading hunts...
            </div>
          ) : hunts.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-40 text-slate-500 text-sm gap-2">
              <Shield className="w-8 h-8 opacity-40" />
              <p>No threat hunts yet. Launch your first investigation.</p>
            </div>
          ) : (
            <div className="divide-y divide-slate-800">
              {hunts.map((hunt) => (
                <button
                  key={hunt.id}
                  onClick={() => openHunt(hunt.id)}
                  className={`w-full text-left px-4 py-3 hover:bg-slate-800/50 transition-colors ${selectedHunt?.id === hunt.id ? "bg-cyan-500/5 border-l-2 border-cyan-500" : ""}`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-medium text-slate-200 truncate">{hunt.title}</p>
                      <p className="text-xs text-slate-500 mt-0.5 truncate">{hunt.hypothesis}</p>
                      <div className="flex items-center gap-2 mt-1.5">
                        <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded border ${getConfidenceBadge(hunt.confidence)}`}>
                          {hunt.confidence}
                        </span>
                        <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded border ${getStatusBadge(hunt.status)}`}>
                          {hunt.status}
                        </span>
                        <span className="text-[10px] text-slate-500">{hunt.findings_count} events</span>
                      </div>
                    </div>
                    <ChevronRight className="w-4 h-4 text-slate-500 mt-1 shrink-0" />
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Hunt Detail */}
        <div className="xl:col-span-3 bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden">
          {detailLoading ? (
            <div className="flex items-center justify-center h-80 text-slate-400 text-sm">
              <RefreshCw className="w-4 h-4 mr-2 animate-spin" /> Loading investigation...
            </div>
          ) : !selectedHunt ? (
            <div className="flex flex-col items-center justify-center h-80 text-slate-500 text-sm gap-2">
              <Search className="w-10 h-10 opacity-30" />
              <p>Select an investigation to view its timeline and correlations.</p>
            </div>
          ) : (
            <div className="flex flex-col h-full">
              <div className="px-5 py-4 border-b border-slate-800">
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <h2 className="text-sm font-bold text-slate-100">{selectedHunt.title}</h2>
                    <p className="text-xs text-slate-400 mt-0.5">{selectedHunt.hypothesis}</p>
                  </div>
                  <select
                    value={selectedHunt.status}
                    onChange={(e) => updateStatus(selectedHunt.id, e.target.value)}
                    className="text-xs bg-slate-800 border border-slate-700 text-slate-200 rounded-lg px-2 py-1.5"
                  >
                    <option value="ACTIVE">ACTIVE</option>
                    <option value="COMPLETED">COMPLETED</option>
                    <option value="ARCHIVED">ARCHIVED</option>
                  </select>
                </div>
                <div className="flex gap-3 mt-3">
                  <div className="text-xs text-slate-400">Confidence: <span className={`font-bold ${getConfidenceBadge(selectedHunt.confidence).split(" ")[0]}`}>{selectedHunt.confidence}</span></div>
                  <div className="text-xs text-slate-400">Events: <span className="font-bold text-slate-200">{selectedHunt.findings_count}</span></div>
                  <div className="text-xs text-slate-400">By: <span className="text-slate-300">{selectedHunt.created_by}</span></div>
                </div>
              </div>

              {/* Timeline */}
              <div className="flex-1 overflow-y-auto p-4 space-y-3">
                <p className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Correlation Timeline</p>
                {selectedHunt.timeline.length === 0 ? (
                  <p className="text-slate-500 text-sm">No correlated events found for this hunt.</p>
                ) : (
                  selectedHunt.timeline.map((ev, idx) => (
                    <div key={idx} className="flex gap-3">
                      <div className="flex flex-col items-center">
                        <div className="w-2 h-2 rounded-full bg-cyan-500 mt-1 shrink-0" />
                        {idx < selectedHunt.timeline.length - 1 && <div className="w-px flex-1 bg-slate-700 mt-1" />}
                      </div>
                      <div className="bg-slate-800/60 border border-slate-700/50 rounded-lg p-3 mb-1 flex-1">
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <span className="text-xs font-semibold text-cyan-400">{ev.event_category}</span>
                          <span className={`text-[10px] px-1.5 py-0.5 rounded border font-semibold ${getConfidenceBadge(ev.confidence_level)}`}>
                            {ev.confidence_level} ({Math.round(ev.confidence_score)}%)
                          </span>
                        </div>
                        <p className="text-xs text-slate-300">{ev.evidence}</p>
                        <div className="flex items-center gap-2 mt-1.5">
                          <span className="text-[10px] text-slate-500 font-mono">{ev.entity_key}: {ev.entity_value}</span>
                          <span className="text-[10px] text-slate-600">{new Date(ev.timestamp).toLocaleString()}</span>
                        </div>
                      </div>
                    </div>
                  ))
                )}

                {/* Relationships */}
                {selectedHunt.graph_relationships.length > 0 && (
                  <div className="mt-4">
                    <p className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Entity Relationships</p>
                    <div className="space-y-1.5">
                      {selectedHunt.graph_relationships.map((rel, idx) => (
                        <div key={idx} className="flex items-center gap-2 text-xs text-slate-400">
                          <span className="text-slate-200 font-mono">{rel.source}</span>
                          <span className="text-cyan-500">→ {rel.relation} →</span>
                          <span className="text-slate-200 font-mono">{rel.target}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Create Hunt Modal */}
      {showModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-md p-6">
            <div className="flex items-center justify-between mb-5">
              <h3 className="text-base font-bold text-slate-100">Launch New Threat Hunt</h3>
              <button onClick={() => setShowModal(false)} className="text-slate-400 hover:text-slate-200"><X className="w-5 h-5" /></button>
            </div>
            <div className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Investigation Title *</label>
                <input
                  value={form.title}
                  onChange={e => setForm(p => ({ ...p, title: e.target.value }))}
                  placeholder="e.g., Suspicious PowerShell Execution Campaign"
                  className="w-full bg-slate-800 border border-slate-700 text-slate-200 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Hunting Hypothesis *</label>
                <textarea
                  value={form.hypothesis}
                  onChange={e => setForm(p => ({ ...p, hypothesis: e.target.value }))}
                  placeholder="e.g., Threat actor is using PowerShell to establish persistence via registry run keys..."
                  rows={3}
                  className="w-full bg-slate-800 border border-slate-700 text-slate-200 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-cyan-500 resize-none"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Target Entity (optional)</label>
                <input
                  value={form.target_entity}
                  onChange={e => setForm(p => ({ ...p, target_entity: e.target.value }))}
                  placeholder="e.g., 192.168.1.50 or WORKSTATION-07"
                  className="w-full bg-slate-800 border border-slate-700 text-slate-200 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>
            <div className="flex gap-3 mt-6">
              <button onClick={() => setShowModal(false)} className="flex-1 px-4 py-2 border border-slate-700 text-slate-300 rounded-lg text-sm hover:bg-slate-800 transition-colors">
                Cancel
              </button>
              <button
                onClick={createHunt}
                disabled={creating || !form.title.trim() || !form.hypothesis.trim()}
                className="flex-1 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-lg text-sm font-medium transition-colors"
              >
                {creating ? "Launching..." : "Launch Hunt"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
