import React, { useState, useEffect } from "react";
import { Bot, Send, AlertTriangle, User, FileText } from "lucide-react";
import { api } from "../services/api";

interface Message {
  role: "user" | "assistant";
  text: string;
  evidence?: string[];
  actions?: Array<{ action: string; requires_approval: boolean; risk: string }>;
}

interface SelectOption {
  id: number;
  label: string;
}

export const AIAssistantPage: React.FC = () => {
  const [messages, setMessages] = useState<Message[]>([
    {
      role: "assistant",
      text: "Greetings. I am the CyberGuard AI SOC Analyst. I distinguish confirmed telemetry facts from investigative hypotheses and require explicit human approval for all modifying or containment actions. Select a context scope below or ask any security question."
    }
  ]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [contextType, setContextType] = useState<string>("general");
  const [contextId, setContextId] = useState<number | undefined>(undefined);
  const [contextOptions, setContextOptions] = useState<SelectOption[]>([]);

  useEffect(() => {
    setContextId(undefined);
    setContextOptions([]);
    const loadOptions = async () => {
      try {
        if (contextType === "incident") {
          const incs = await api.listIncidents();
          const opts = incs.map((i: { id: number; incident_code: string; title: string }) => ({
            id: i.id,
            label: `${i.incident_code}: ${i.title}`
          }));
          setContextOptions(opts);
          if (opts.length > 0) setContextId(opts[0].id);
        } else if (contextType === "vulnerability") {
          const vulns = await api.listVulnerabilities();
          const opts = vulns.map((v: { id: number; cve_id?: string; title: string }) => ({
            id: v.id,
            label: `${v.cve_id || "VULN"}: ${v.title}`
          }));
          setContextOptions(opts);
          if (opts.length > 0) setContextId(opts[0].id);
        } else if (contextType === "threat_hunt") {
          const hunts = await api.listThreatHunts();
          const opts = hunts.map((h: { id: number; title: string }) => ({
            id: h.id,
            label: h.title
          }));
          setContextOptions(opts);
          if (opts.length > 0) setContextId(opts[0].id);
        }
      } catch (e) {
        console.error(e);
      }
    };
    loadOptions();
  }, [contextType]);

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!input.trim() || loading) return;

    const userMsg: Message = { role: "user", text: input };
    setMessages((prev) => [...prev, userMsg]);
    const prompt = input;
    setInput("");
    setLoading(true);

    try {
      const res = await api.queryAIAssistant(prompt, contextType, contextId);
      const aiMsg: Message = {
        role: "assistant",
        text: res.response,
        evidence: res.evidence_references,
        actions: res.recommended_actions
      };
      setMessages((prev) => [...prev, aiMsg]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        { role: "assistant", text: `Error querying AI SOC Analyst: ${err instanceof Error ? err.message : "Unknown error"}` }
      ]);
    } finally {
      setLoading(false);
    }
  };

  const handleGenerateReport = async () => {
    if (!contextId || loading) return;
    setMessages((prev) => [...prev, { role: "user", text: `Generate formal investigation report for Incident #${contextId}` }]);
    setLoading(true);
    try {
      const res = await api.generateInvestigationReport(contextId);
      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          text: res.response,
          evidence: res.evidence_references,
          actions: res.recommended_actions
        }
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        { role: "assistant", text: `Report generation failed: ${err instanceof Error ? err.message : "Unknown error"}` }
      ]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4 flex flex-col h-[calc(100vh-8rem)]">
      <div className="pb-4 border-b border-slate-800 shrink-0 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
            <span>AI SOC Analyst</span>
            <span className="text-[10px] bg-cyan-950 text-cyan-400 border border-cyan-800/50 px-2 py-0.5 rounded font-mono">
              HUMAN-IN-THE-LOOP SAFEGUARDED
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Investigate incidents, correlate threat hunts, prioritize ASM exposure, and draft remediation plans. Confirmed facts are strictly separated from hypotheses.
          </p>
        </div>

        {/* Context Selector Bar */}
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={contextType}
            onChange={(e) => setContextType(e.target.value)}
            className="bg-slate-900 border border-slate-700 text-slate-200 rounded-lg px-3 py-1.5 text-xs focus:outline-none focus:border-cyan-500"
          >
            <option value="general">General SOC Query</option>
            <option value="incident">Incident Context</option>
            <option value="vulnerability">Vulnerability Context</option>
            <option value="threat_hunt">Threat Hunt Context</option>
            <option value="asm">Attack Surface (ASM)</option>
            <option value="soar">SOAR Playbooks</option>
          </select>

          {contextOptions.length > 0 && (
            <select
              value={contextId ?? ""}
              onChange={(e) => setContextId(Number(e.target.value))}
              className="bg-slate-900 border border-slate-700 text-cyan-300 rounded-lg px-3 py-1.5 text-xs max-w-xs focus:outline-none focus:border-cyan-500"
            >
              {contextOptions.map((opt) => (
                <option key={opt.id} value={opt.id}>{opt.label}</option>
              ))}
            </select>
          )}

          {contextType === "incident" && contextId && (
            <button
              type="button"
              onClick={handleGenerateReport}
              disabled={loading}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white rounded-lg text-xs font-medium transition-colors"
            >
              <FileText className="w-3.5 h-3.5" />
              <span>Generate Investigation Report</span>
            </button>
          )}
        </div>
      </div>

      {/* Chat Thread */}
      <div className="flex-1 overflow-y-auto space-y-4 p-4 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
        {messages.map((m, idx) => (
          <div
            key={idx}
            className={`flex items-start space-x-3 ${m.role === "user" ? "justify-end" : "justify-start"}`}
          >
            {m.role === "assistant" && (
              <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shrink-0">
                <Bot className="w-5 h-5" />
              </div>
            )}
            <div
              className={`max-w-2xl rounded-xl p-4 text-xs leading-relaxed space-y-3 ${
                m.role === "user"
                  ? "bg-cyan-600 text-white rounded-br-none"
                  : "bg-slate-950 border border-slate-800 text-slate-200 rounded-bl-none shadow-md"
              }`}
            >
              <div className="whitespace-pre-wrap">{m.text}</div>

              {m.evidence && m.evidence.length > 0 && (
                <div className="pt-2 border-t border-slate-800 text-[11px]">
                  <div className="text-cyan-400 font-semibold mb-1">Grounded Evidence Sources:</div>
                  <ul className="list-disc list-inside text-slate-400 space-y-0.5">
                    {m.evidence.map((ev, i) => (
                      <li key={i}>{ev}</li>
                    ))}
                  </ul>
                </div>
              )}

              {m.actions && m.actions.length > 0 && (
                <div className="pt-2 border-t border-slate-800 text-[11px] space-y-1.5">
                  <div className="text-amber-400 font-semibold flex items-center space-x-1">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    <span>Recommended SOC Remediations:</span>
                  </div>
                  <div className="space-y-1">
                    {m.actions.map((act, i) => (
                      <div key={i} className="flex items-center justify-between p-2 rounded bg-slate-900 border border-slate-800">
                        <span className="text-slate-300 font-medium">{act.action}</span>
                        <div className="flex items-center gap-1.5">
                          {act.requires_approval && (
                            <span className="px-1.5 py-0.5 rounded text-[9px] bg-amber-950 text-amber-400 border border-amber-800/40">
                              Approval Required
                            </span>
                          )}
                          <span className="px-1.5 py-0.5 rounded text-[9px] bg-red-950 text-red-400 border border-red-800/40">
                            Risk: {act.risk}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
            {m.role === "user" && (
              <div className="w-8 h-8 rounded-lg bg-slate-800 flex items-center justify-center text-slate-300 shrink-0">
                <User className="w-4 h-4" />
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Input Field */}
      <form onSubmit={handleSend} className="flex gap-3 shrink-0">
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask AI SOC Analyst: 'Analyze lateral movement indicators' or 'Prioritize our attack surface risks'..."
          className="flex-1 bg-slate-900 border border-slate-800 rounded-xl px-4 py-2.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500/50 shadow-inner"
        />
        <button
          type="submit"
          disabled={loading}
          className="px-5 py-2.5 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-xl text-xs font-semibold flex items-center space-x-2 transition-colors shadow-lg shadow-cyan-500/20"
        >
          <Send className="w-3.5 h-3.5" />
          <span>{loading ? "Analyzing..." : "Send"}</span>
        </button>
      </form>
    </div>
  );
};
