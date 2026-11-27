import React, { useState, useEffect } from "react";
import { Clock, Play, RefreshCw, AlertTriangle, CheckCircle, X, Settings } from "lucide-react";
import { api } from "../services/api";

interface ScheduledJob {
  id: number;
  job_name: string;
  description: string;
  interval_minutes: number;
  status: string;
  is_active: boolean;
  last_run: string | null;
  next_run: string | null;
  last_result: string | null;
}

const STATUS_COLORS: Record<string, string> = {
  IDLE: "text-slate-300 bg-slate-700/30 border-slate-600/30",
  SUCCESS: "text-green-400 bg-green-500/10 border-green-500/30",
  RUNNING: "text-cyan-400 bg-cyan-500/10 border-cyan-500/30",
  FAILED: "text-red-400 bg-red-500/10 border-red-500/30",
  PAUSED: "text-amber-400 bg-amber-500/10 border-amber-500/30",
};

const JOB_DISPLAY: Record<string, { label: string; description: string }> = {
  ssl_monitor: { label: "SSL Certificate Monitor", description: "Checks certificate expiry on all monitored website assets. Alerts if < 30 days remaining." },
  asset_attack_surface: { label: "Attack Surface Discovery", description: "Runs TCP port discovery and exposure analysis on all authorized assets." },
  endpoint_health: { label: "Endpoint Health Check", description: "Marks endpoints OFFLINE if no heartbeat received within 10 minutes. Generates alerts." },
  threat_intel_sync: { label: "Threat Intelligence Sync", description: "Refreshes threat indicator last_seen timestamps from configured intelligence feeds." },
};

export const SchedulerPage: React.FC = () => {
  const [jobs, setJobs] = useState<ScheduledJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [runningJob, setRunningJob] = useState<string | null>(null);
  const [runResult, setRunResult] = useState<Record<string, string>>({});
  const [error, setError] = useState("");

  const loadJobs = async () => {
    setLoading(true);
    try {
      const data = await api.listScheduledJobs();
      setJobs(data);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load jobs");
    } finally {
      setLoading(false);
    }
  };

  const runNow = async (jobName: string) => {
    setRunningJob(jobName);
    setRunResult(prev => ({ ...prev, [jobName]: "" }));
    try {
      const result = await api.runJobNow(jobName);
      setRunResult(prev => ({ ...prev, [jobName]: result.result }));
      loadJobs(); // Refresh to show updated last_run
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : "Job failed";
      setRunResult(prev => ({ ...prev, [jobName]: `Error: ${msg}` }));
      setError(msg);
    } finally {
      setRunningJob(null);
    }
  };

  useEffect(() => { loadJobs(); }, []);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <Clock className="w-5 h-5 text-cyan-400" />
            Background Monitoring Scheduler
          </h1>
          <p className="text-slate-400 text-sm mt-1">Manage recurring security checks, intelligence syncs, and health monitors.</p>
        </div>
        <button onClick={loadJobs} className="flex items-center gap-2 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-sm transition-colors">
          <RefreshCw className="w-4 h-4" /> Refresh
        </button>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/30 text-red-400 text-sm px-4 py-3 rounded-lg flex items-center gap-2">
          <AlertTriangle className="w-4 h-4" /> {error}
          <button onClick={() => setError("")} className="ml-auto"><X className="w-4 h-4" /></button>
        </div>
      )}

      {loading ? (
        <div className="flex items-center justify-center h-40 text-slate-400 text-sm">
          <RefreshCw className="w-4 h-4 mr-2 animate-spin" /> Loading scheduler...
        </div>
      ) : (
        <div className="space-y-4">
          {jobs.map(job => {
            const display = JOB_DISPLAY[job.job_name] || { label: job.job_name, description: job.description };
            const isRunning = runningJob === job.job_name;
            const result = runResult[job.job_name];

            return (
              <div key={job.id} className="bg-slate-900/90 border border-slate-800 rounded-xl p-5">
                <div className="flex items-start justify-between gap-4">
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-3 mb-1">
                      <Settings className="w-4 h-4 text-cyan-400 shrink-0" />
                      <h3 className="text-sm font-semibold text-slate-200">{display.label}</h3>
                      <span className={`text-[10px] font-semibold px-2 py-0.5 rounded border ${STATUS_COLORS[job.status.toUpperCase()] || "text-slate-400 border-slate-700"}`}>
                        {job.status.toUpperCase()}
                      </span>
                      {!job.is_active && (
                        <span className="text-[10px] text-slate-500 border border-slate-700 px-1.5 py-0.5 rounded">DISABLED</span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400 mb-3">{display.description}</p>

                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
                      <div>
                        <p className="text-slate-500">Interval</p>
                        <p className="text-slate-200 font-medium">Every {job.interval_minutes} min</p>
                      </div>
                      <div>
                        <p className="text-slate-500">Last Run</p>
                        <p className="text-slate-200">{job.last_run ? new Date(job.last_run).toLocaleString() : "Never"}</p>
                      </div>
                      <div>
                        <p className="text-slate-500">Next Run</p>
                        <p className="text-slate-200">{job.next_run ? new Date(job.next_run).toLocaleString() : "On demand"}</p>
                      </div>
                      <div className="col-span-2 md:col-span-1">
                        <p className="text-slate-500">Last Result</p>
                        <p className="text-slate-300 truncate" title={job.last_result || undefined}>
                          {job.last_result || "No result yet"}
                        </p>
                      </div>
                    </div>

                    {result && (
                      <div className={`mt-3 text-xs px-3 py-2 rounded-lg ${result.startsWith("Error") ? "bg-red-500/10 border border-red-500/20 text-red-400" : "bg-green-500/10 border border-green-500/20 text-green-400"}`}>
                        {result.startsWith("Error") ? <AlertTriangle className="w-3 h-3 inline mr-1" /> : <CheckCircle className="w-3 h-3 inline mr-1" />}
                        {result}
                      </div>
                    )}
                  </div>

                  <button
                    onClick={() => runNow(job.job_name)}
                    disabled={isRunning || !job.is_active}
                    className="flex items-center gap-2 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-lg text-xs font-medium transition-colors shrink-0"
                  >
                    {isRunning ? (
                      <><RefreshCw className="w-3.5 h-3.5 animate-spin" /> Running...</>
                    ) : (
                      <><Play className="w-3.5 h-3.5" /> Run Now</>
                    )}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
