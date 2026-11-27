import React, { useState, useEffect } from "react";
import { Wifi, Plus, Play, CheckCircle2, AlertTriangle, ShieldCheck, RefreshCw } from "lucide-react";
import { api } from "../services/api";

export const NetworkMonitorPage: React.FC = () => {
  const [subnets, setSubnets] = useState<any[]>([]);
  const [events, setEvents] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [showAddModal, setShowAddModal] = useState(false);
  const [newSubnetName, setNewSubnetName] = useState("");
  const [newSubnetCidr, setNewSubnetCidr] = useState("");
  const [confirmScope, setConfirmScope] = useState(false);
  const [scanResult, setScanResult] = useState<any>(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fetchData = async () => {
    setLoading(true);
    try {
      const [subs, evts] = await Promise.all([
        api.listNetworkSubnets(),
        api.getNetworkEvents()
      ]);
      setSubnets(subs);
      setEvents(evts);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!confirmScope) {
      setError("Explicit authorization confirmation is required for network monitoring.");
      return;
    }
    setError(null);
    try {
      await api.createNetworkSubnet({
        name: newSubnetName,
        subnet: newSubnetCidr,
        scope_confirmed: true
      });
      setShowAddModal(false);
      setNewSubnetName("");
      setNewSubnetCidr("");
      setConfirmScope(false);
      fetchData();
    } catch (err: any) {
      setError(err.message || "Failed to register subnet");
    }
  };

  const handleScanSubnet = async (subnet: string) => {
    setScanning(true);
    setScanResult(null);
    try {
      const res = await api.scanNetworkSubnet(subnet);
      setScanResult(res);
    } catch (err: any) {
      alert(err.message || "Discovery scan failed");
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 border-b border-slate-800 gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
            <span>Network Security Monitor</span>
            <span className="text-[10px] bg-cyan-950 text-cyan-400 border border-cyan-800/50 px-2 py-0.5 rounded font-mono">
              PASSIVE SENSOR & DISCOVERY
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Authorized network discovery, passive traffic inspection, and unusual connection telemetry.
          </p>
        </div>
        <div className="flex items-center space-x-2 self-start sm:self-auto">
          <button
            onClick={fetchData}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-medium transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Refresh</span>
          </button>
          <button
            onClick={() => { setShowAddModal(true); setError(null); }}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium transition-colors shadow-lg shadow-cyan-500/20"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Register Subnet</span>
          </button>
        </div>
      </div>

      {/* Discovery Result Banner */}
      {scanResult && (
        <div className="p-4 rounded-xl bg-slate-900 border border-cyan-500/40 shadow-xl flex items-center justify-between text-xs">
          <div>
            <span className="text-cyan-400 font-bold font-mono">Discovery Complete: {scanResult.subnet}</span>
            <span className="ml-2 text-slate-300">
              Discovered {scanResult.active_hosts_discovered} active responsive IP nodes within authorized scope.
            </span>
          </div>
          <button onClick={() => setScanResult(null)} className="text-slate-400 hover:text-slate-200">✕</button>
        </div>
      )}

      {/* Subnets Grid */}
      <div className="space-y-2">
        <h2 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Authorized Network Ranges</h2>
        {subnets.length > 0 ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {subnets.map((sub) => (
              <div key={sub.id || sub.subnet} className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl flex flex-col justify-between space-y-3">
                <div>
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-cyan-400 text-sm">{sub.subnet}</span>
                    <span className="text-[10px] bg-emerald-950 text-emerald-400 border border-emerald-800/40 px-2 py-0.5 rounded font-medium">
                      {sub.status}
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-slate-200 mt-1">{sub.name}</div>
                  <div className="text-[11px] text-slate-500 font-mono mt-0.5">
                    Authorized By: {sub.authorized_by || "SOC Administrator"}
                  </div>
                </div>
                <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between">
                  <span className="text-[11px] text-slate-400">Scope Verified</span>
                  <button
                    onClick={() => handleScanSubnet(sub.subnet)}
                    disabled={scanning}
                    className="flex items-center space-x-1.5 px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-cyan-300 rounded text-xs transition-colors"
                  >
                    <Play className="w-3 h-3" />
                    <span>Run Safe Discovery</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="p-8 rounded-xl bg-slate-900/60 border border-slate-800 text-center text-slate-500 text-xs">
            No authorized network subnets registered. Click "Register Subnet" to add an approved CIDR range.
          </div>
        )}
      </div>

      {/* Live Flow Logs */}
      <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl">
        <h2 className="text-sm font-semibold text-slate-200 mb-3">Live Network Flow Log Telemetry</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead className="bg-slate-950 text-slate-400 uppercase text-[10px] border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-3">Time</th>
                <th className="py-2.5 px-3">Source Socket</th>
                <th className="py-2.5 px-3">Destination Socket</th>
                <th className="py-2.5 px-3">Protocol</th>
                <th className="py-2.5 px-3">Indicator Flag</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {events.length > 0 ? (
                events.map((evt, idx) => (
                  <tr key={idx} className="hover:bg-slate-800/30">
                    <td className="py-2.5 px-3 text-slate-400">{evt.time}</td>
                    <td className="py-2.5 px-3 text-slate-200">{evt.src}</td>
                    <td className="py-2.5 px-3 text-cyan-400 font-bold">{evt.dst}</td>
                    <td className="py-2.5 px-3 text-slate-300">{evt.proto}</td>
                    <td className="py-2.5 px-3 font-sans">
                      <span className={`text-[11px] font-medium ${
                        evt.severity === "High" ? "text-red-400" : "text-slate-400"
                      }`}>
                        {evt.flag}
                      </span>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-slate-500 font-sans">
                    No network flow events recorded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Register Subnet Modal */}
      {showAddModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-md w-full p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <span className="font-bold text-slate-200 text-sm">Register Authorized Subnet</span>
              <button onClick={() => setShowAddModal(false)} className="text-slate-400 hover:text-slate-200 text-xs">✕</button>
            </div>
            <form onSubmit={handleRegister} className="space-y-3 text-xs">
              <div>
                <label className="text-slate-400 block mb-1">Subnet Label / Department</label>
                <input
                  type="text"
                  value={newSubnetName}
                  onChange={(e) => setNewSubnetName(e.target.value)}
                  placeholder="e.g. SOC Lab & Servers"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200"
                  required
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Network CIDR Range</label>
                <input
                  type="text"
                  value={newSubnetCidr}
                  onChange={(e) => setNewSubnetCidr(e.target.value)}
                  placeholder="e.g. 192.168.1.0/24 or 10.0.0.0/16"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 font-mono"
                  required
                />
              </div>
              <div className="flex items-center space-x-2 pt-1 text-slate-300">
                <input
                  type="checkbox"
                  id="scopeConf"
                  checked={confirmScope}
                  onChange={(e) => setConfirmScope(e.target.checked)}
                  className="rounded bg-slate-950 border-slate-700 text-cyan-500"
                  required
                />
                <label htmlFor="scopeConf" className="cursor-pointer text-[11px]">
                  I confirm explicit authorization to monitor and assess this network range.
                </label>
              </div>

              {error && (
                <div className="p-2.5 rounded bg-red-950/40 border border-red-800/50 text-red-400 text-xs">
                  {error}
                </div>
              )}

              <button
                type="submit"
                className="w-full py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg font-semibold"
              >
                Register & Enable Monitoring
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
