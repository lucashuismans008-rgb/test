import React, { useState, useEffect } from "react";
import { Sliders, Users, Activity, ShieldCheck, Database, RefreshCw } from "lucide-react";
import { api } from "../services/api";

export const AdministrationPage: React.FC = () => {
  const [users, setUsers] = useState<any[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [health, setHealth] = useState<any>(null);

  const fetchData = async () => {
    try {
      const u = await api.listUsers();
      setUsers(u);
      const a = await api.listAuditLogs();
      setAuditLogs(a);
      const h = await api.getSystemHealth();
      setHealth(h);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-800">
        <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
          <span>System Administration & Audit Logs</span>
          <span className="text-[10px] bg-red-950 text-red-400 border border-red-800/50 px-2 py-0.5 rounded font-mono">
            SUPERVISOR
          </span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Manage system health diagnostics, user accounts, role-based access control (RBAC), and persistent audit trails.
        </p>
      </div>

      {/* System Health Diagnostics */}
      {health && (
        <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
          <h2 className="text-sm font-semibold text-slate-200 mb-3 flex items-center space-x-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            <span>Operational Subsystem Health</span>
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-slate-500 text-[10px]">BACKEND ENGINE</div>
              <div className="text-emerald-400 font-bold mt-1">{health.api_service}</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-slate-500 text-[10px]">DATABASE PERSISTENCE</div>
              <div className="text-emerald-400 font-bold mt-1">{health.database}</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-slate-500 text-[10px]">SCANNER SUBSYSTEM</div>
              <div className="text-cyan-400 font-bold mt-1">{health.scanner_subsystem}</div>
            </div>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
              <div className="text-slate-500 text-[10px]">TENANCY ISOLATION</div>
              <div className="text-slate-300 mt-1">{health.active_tenancy_mode}</div>
            </div>
          </div>
        </div>
      )}

      {/* Users Table */}
      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl overflow-x-auto">
        <h2 className="text-sm font-semibold text-slate-200 mb-3 flex items-center space-x-2">
          <Users className="w-4 h-4 text-cyan-400" />
          <span>Organization Users & Roles ({users.length})</span>
        </h2>
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-950 text-slate-400 uppercase font-mono text-[10px] border-b border-slate-800">
            <tr>
              <th className="py-2.5 px-4">Full Name</th>
              <th className="py-2.5 px-4">Email</th>
              <th className="py-2.5 px-4">Role</th>
              <th className="py-2.5 px-4">MFA Status</th>
              <th className="py-2.5 px-4">Active</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {users.map((u) => (
              <tr key={u.id} className="hover:bg-slate-800/30">
                <td className="py-3 px-4 font-semibold text-slate-200">{u.full_name}</td>
                <td className="py-3 px-4 font-mono text-slate-400">{u.email}</td>
                <td className="py-3 px-4">
                  <span className="px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800/40 text-[10px] font-bold">
                    {u.role}
                  </span>
                </td>
                <td className="py-3 px-4">
                  <span className={`text-[10px] font-semibold ${u.totp_enabled ? "text-emerald-400" : "text-slate-500"}`}>
                    {u.totp_enabled ? "Enforced" : "Disabled"}
                  </span>
                </td>
                <td className="py-3 px-4 text-emerald-400 font-bold">Yes</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Audit Logs */}
      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl overflow-x-auto">
        <h2 className="text-sm font-semibold text-slate-200 mb-3">Immutable Audit Log Trail</h2>
        <table className="w-full text-left font-mono text-xs">
          <thead className="bg-slate-950 text-slate-400 uppercase text-[10px] border-b border-slate-800">
            <tr>
              <th className="py-2.5 px-3">Timestamp</th>
              <th className="py-2.5 px-3">Actor Email</th>
              <th className="py-2.5 px-3">Action</th>
              <th className="py-2.5 px-3">Target Resource</th>
              <th className="py-2.5 px-3">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60 text-[11px]">
            {auditLogs.map((log) => (
              <tr key={log.id} className="hover:bg-slate-800/30">
                <td className="py-2.5 px-3 text-slate-500">{new Date(log.created_at).toLocaleString()}</td>
                <td className="py-2.5 px-3 text-cyan-400">{log.user_email}</td>
                <td className="py-2.5 px-3 font-bold text-slate-200">{log.action}</td>
                <td className="py-2.5 px-3 text-slate-400">{log.resource_type} #{log.resource_id}</td>
                <td className="py-2.5 px-3 text-slate-300 max-w-sm truncate">{log.details}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
