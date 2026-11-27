import React, { useState } from "react";
import { FileText, Search, Play, AlertTriangle, ShieldCheck } from "lucide-react";
import { api } from "../services/api";

const SAMPLE_LOGS = `192.168.1.105 - - [25/Nov/2026:23:40:12 +0000] "GET /../../etc/passwd HTTP/1.1" 403 287
2026-11-25T23:40:15Z host-01 WindowsEvent: EventID=4625 AccountName=administrator LogonType=3 Status=0xC000006D
2026-11-25T23:40:18Z host-01 WindowsEvent: EventID=7045 ServiceName=SuspiciousSvc ImagePath=C:\\Temp\\c2.exe
Nov 25 23:41:00 server-02 sshd[4912]: Failed password for invalid user root from 198.51.100.45 port 55412 ssh2`;

export const LogAnalyzerPage: React.FC = () => {
  const [logs, setLogs] = useState(SAMPLE_LOGS);
  const [format, setFormat] = useState("auto");
  const [analyzing, setAnalyzing] = useState(false);
  const [events, setEvents] = useState<any[]>([]);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setAnalyzing(true);
    try {
      const res = await api.analyzeLogs(logs, format);
      setEvents(res.events || []);
    } catch (e) {
      console.error(e);
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-800">
        <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
          <span>Security Log Analyzer</span>
          <span className="text-[10px] bg-cyan-950 text-cyan-400 border border-cyan-800/50 px-2 py-0.5 rounded font-mono">
            MULTI-SOURCE CORRELATION
          </span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Parse and correlate Windows Event Logs, Syslog, Web Server (Nginx/Apache), and JSON logs for attack signatures.
        </p>
      </div>

      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-4">
        <form onSubmit={handleAnalyze} className="space-y-3">
          <div>
            <label className="text-[11px] text-slate-400 block mb-1">Paste Raw Log Stream</label>
            <textarea
              value={logs}
              onChange={(e) => setLogs(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs text-slate-200 font-mono h-36 focus:outline-none focus:border-cyan-500/50"
              required
            />
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={analyzing}
              className="px-5 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-semibold shadow-lg shadow-cyan-500/20"
            >
              {analyzing ? "Correlating Events..." : "Parse & Correlate Logs"}
            </button>
          </div>
        </form>
      </div>

      {events.length > 0 && (
        <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Parsed & Flagged Security Events ({events.length})</h2>
          <div className="space-y-2.5">
            {events.map((evt, idx) => (
              <div key={idx} className="p-3 bg-slate-950 rounded-lg border border-slate-800 text-xs space-y-1.5 font-mono">
                <div className="flex items-center justify-between">
                  <span className="text-cyan-400 font-bold">{evt.source}</span>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-sans font-bold ${
                    evt.severity === "Critical" ? "bg-red-950 text-red-400 border border-red-800/40" :
                    evt.severity === "High" ? "bg-orange-950 text-orange-400 border border-orange-800/40" :
                    "bg-blue-950 text-blue-400 border border-blue-800/40"
                  }`}>
                    {evt.severity}
                  </span>
                </div>
                <div className="text-slate-300 break-all">{evt.raw_message}</div>
                {evt.suspicious_indicators?.length > 0 && (
                  <div className="pt-1.5 border-t border-slate-900 font-sans text-[11px] text-amber-400 flex items-center space-x-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>{evt.suspicious_indicators.join(", ")}</span>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
