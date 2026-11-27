import React, { useState, useEffect } from "react";
import { AlertTriangle, Plus, Search, ShieldCheck, CheckCircle2, Clock, ArrowRight } from "lucide-react";
import { api } from "../services/api";
import { Incident } from "../types";

export const IncidentResponsePage: React.FC = () => {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedInc, setSelectedInc] = useState<any>(null);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newDesc, setNewDesc] = useState("");
  const [newSeverity, setNewSeverity] = useState("High");

  const fetchIncidents = async () => {
    setLoading(true);
    try {
      const data = await api.listIncidents();
      setIncidents(data);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIncidents();
  }, []);

  const handleSelectIncident = async (id: number) => {
    try {
      const full = await api.getIncident(id);
      setSelectedInc(full);
    } catch (e) {
      console.error(e);
    }
  };

  const handleStatusChange = async (id: number, status: string) => {
    try {
      await api.updateIncident(id, {
        status,
        timeline_action: `Status changed to ${status}`,
        timeline_notes: `Analyst updated status.`
      });
      fetchIncidents();
      handleSelectIncident(id);
    } catch (e) {
      console.error(e);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createIncident({
        title: newTitle,
        description: newDesc,
        severity: newSeverity,
        detection_source: "SOC Analyst Triage"
      });
      setShowCreateModal(false);
      setNewTitle("");
      setNewDesc("");
      fetchIncidents();
    } catch (e) {
      console.error(e);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 border-b border-slate-800 gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
            <span>Incident Response Center</span>
            <span className="text-[10px] bg-red-950 text-red-400 border border-red-800/50 px-2 py-0.5 rounded font-mono">
              SOC TRIAGE & FORENSICS
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Manage containment, forensic evidence, analyst timelines, and resolution audits.
          </p>
        </div>
        <button
          onClick={() => setShowCreateModal(true)}
          className="flex items-center space-x-1.5 px-3 py-1.5 bg-red-600 hover:bg-red-500 text-white rounded-lg text-xs font-medium self-start sm:self-auto transition-colors shadow-lg shadow-red-500/20"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>New Incident</span>
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Incidents List */}
        <div className="lg:col-span-1 space-y-3">
          <h2 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Active Investigations</h2>
          <div className="space-y-2">
            {incidents.length === 0 ? (
              <div className="p-8 rounded-xl bg-slate-900/40 border border-slate-800 text-center text-slate-500 text-xs">
                No security incidents detected.
              </div>
            ) : (
              incidents.map((inc) => (
                <div
                  key={inc.id}
                  onClick={() => handleSelectIncident(inc.id)}
                  className={`p-3.5 rounded-xl border cursor-pointer transition-all ${
                    selectedInc?.incident?.id === inc.id
                      ? "bg-slate-900 border-cyan-500/50 shadow-lg shadow-cyan-500/10"
                      : "bg-slate-900/60 border-slate-800 hover:bg-slate-900"
                  }`}
                >
                  <div className="flex items-center justify-between mb-1">
                    <span className="font-mono font-bold text-cyan-400 text-xs">{inc.incident_code}</span>
                    <span className={`px-2 py-0.2 rounded text-[9px] font-bold ${
                      inc.severity === "Critical" ? "bg-red-950 text-red-400 border border-red-800/40" :
                      inc.severity === "High" ? "bg-orange-950 text-orange-400 border border-orange-800/40" :
                      "bg-yellow-950 text-yellow-400 border border-yellow-800/40"
                    }`}>
                      {inc.severity}
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-slate-200 line-clamp-1">{inc.title}</div>
                  <div className="text-[11px] text-slate-400 mt-1 flex items-center justify-between">
                    <span>Status: {inc.status}</span>
                    <span className="font-mono text-[10px]">{new Date(inc.created_at).toLocaleDateString()}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Selected Incident Details & Timeline */}
        <div className="lg:col-span-2">
          {selectedInc ? (
            <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-5">
              <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                <div>
                  <div className="font-mono text-cyan-400 font-bold text-xs">{selectedInc.incident.incident_code}</div>
                  <h3 className="text-base font-bold text-slate-100 mt-0.5">{selectedInc.incident.title}</h3>
                </div>
                <div className="flex items-center space-x-1">
                  {["Open", "Investigating", "Contained", "Resolved", "Closed"].map((st) => (
                    <button
                      key={st}
                      onClick={() => handleStatusChange(selectedInc.incident.id, st)}
                      className={`px-2 py-1 rounded text-[10px] font-medium transition-colors ${
                        selectedInc.incident.status === st
                          ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500"
                          : "bg-slate-950 border border-slate-800 text-slate-400 hover:bg-slate-800"
                      }`}
                    >
                      {st}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <div className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">Incident Description</div>
                <p className="text-xs text-slate-300 leading-relaxed">{selectedInc.incident.description}</p>
              </div>

              {selectedInc.incident.evidence && (
                <div>
                  <div className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">Forensic Evidence</div>
                  <div className="p-3 rounded-lg bg-slate-950 font-mono text-[11px] text-slate-300 border border-slate-800 break-all">
                    {selectedInc.incident.evidence}
                  </div>
                </div>
              )}

              {/* Timeline */}
              <div>
                <div className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Investigation Audit Timeline</div>
                <div className="space-y-2 border-l-2 border-slate-800 pl-4 ml-1">
                  {selectedInc.timeline?.map((item: any) => (
                    <div key={item.id} className="relative text-xs">
                      <div className="w-2 h-2 rounded-full bg-cyan-400 absolute -left-[21px] top-1"></div>
                      <div className="font-semibold text-slate-200">{item.action}</div>
                      <div className="text-slate-400 text-[11px]">{item.notes}</div>
                      <div className="text-slate-500 text-[10px] font-mono mt-0.5">
                        {item.author} • {new Date(item.timestamp).toLocaleString()}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="p-12 rounded-xl bg-slate-900/60 border border-slate-800 text-center text-slate-500 text-xs">
              <div className="text-sm font-semibold text-slate-400 mb-1">No active investigations.</div>
              <div>Select an incident from the list to review evidence, update status, and manage the audit timeline.</div>
            </div>
          )}
        </div>
      </div>

      {showCreateModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-md w-full p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <span className="font-bold text-slate-200 text-sm">Create Security Incident</span>
              <button onClick={() => setShowCreateModal(false)} className="text-slate-400 hover:text-slate-200 text-xs">✕</button>
            </div>
            <form onSubmit={handleCreate} className="space-y-3 text-xs">
              <div>
                <label className="text-slate-400 block mb-1">Incident Title</label>
                <input
                  type="text"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="e.g. Unauthorized Credential Access"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200"
                  required
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Severity Level</label>
                <select
                  value={newSeverity}
                  onChange={(e) => setNewSeverity(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200"
                >
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Incident Description & Scope</label>
                <textarea
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 h-24"
                  required
                />
              </div>
              <button
                type="submit"
                className="w-full py-2 bg-red-600 hover:bg-red-500 text-white rounded-lg font-semibold"
              >
                Open Incident
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
