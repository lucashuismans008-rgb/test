import React, { useState, useEffect } from "react";
import { Cpu, CheckCircle2, AlertTriangle, RefreshCw, Key, ExternalLink } from "lucide-react";
import { api } from "../services/api";

export const IntegrationsPage: React.FC = () => {
  const [integrations, setIntegrations] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedItem, setSelectedItem] = useState<any | null>(null);
  const [apiKey, setApiKey] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{ success: boolean; message: string } | null>(null);
  const [saving, setSaving] = useState(false);

  const fetchIntegrations = async () => {
    setLoading(true);
    try {
      const data = await api.listIntegrations();
      setIntegrations(data);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIntegrations();
  }, []);

  const handleOpenConfig = (item: any) => {
    setSelectedItem(item);
    setApiKey("");
    setWebhookUrl("");
    setTestResult(null);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedItem) return;
    setSaving(true);
    try {
      await api.configureIntegration(selectedItem.id, { api_key: apiKey, webhook_url: webhookUrl });
      fetchIntegrations();
      setSelectedItem(null);
    } catch (err: any) {
      alert(err.message || "Failed to configure integration");
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async () => {
    if (!selectedItem) return;
    setTesting(true);
    setTestResult(null);
    try {
      const res = await api.testIntegration(selectedItem.id);
      setTestResult({ success: res.success, message: res.message });
      fetchIntegrations();
    } catch (err: any) {
      setTestResult({ success: false, message: err.message || "Connection test failed." });
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 border-b border-slate-800 gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
            <span>Enterprise Integrations & Threat Feeds</span>
            <span className="text-[10px] bg-cyan-950 text-cyan-400 border border-cyan-800/50 px-2 py-0.5 rounded font-mono">
              API CONNECTORS
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Connect external threat intelligence feeds, SIEM forwarders, and security orchestration pipelines.
          </p>
        </div>
        <button
          onClick={fetchIntegrations}
          className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-medium self-start sm:self-auto transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          <span>Refresh Feeds</span>
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {integrations.map((item) => (
          <div key={item.id} className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl flex flex-col justify-between space-y-4">
            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="text-[10px] text-slate-400 font-mono uppercase tracking-wider">{item.category}</span>
                <span className={`text-[10px] font-bold px-2 py-0.5 rounded ${
                  item.status === "Connected"
                    ? "bg-emerald-950 text-emerald-400 border border-emerald-800/40"
                    : "bg-slate-950 text-slate-400 border border-slate-800"
                }`}>
                  {item.status}
                </span>
              </div>
              <h3 className="text-sm font-bold text-slate-200">{item.name}</h3>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">{item.desc}</p>
            </div>
            <button
              onClick={() => handleOpenConfig(item)}
              className="w-full py-1.5 px-3 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-medium transition-colors"
            >
              Configure & Test
            </button>
          </div>
        ))}
      </div>

      {/* Configuration Modal */}
      {selectedItem && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-md w-full p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <span className="font-bold text-slate-200 text-sm">Configure {selectedItem.name}</span>
              <button onClick={() => setSelectedItem(null)} className="text-slate-400 hover:text-slate-200 text-xs">✕</button>
            </div>
            <form onSubmit={handleSave} className="space-y-3 text-xs">
              <div>
                <label className="text-slate-400 block mb-1">API Key / Secret Token</label>
                <input
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="Enter secret API key..."
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 font-mono"
                />
              </div>

              {selectedItem.id === "webhook" && (
                <div>
                  <label className="text-slate-400 block mb-1">Webhook URL</label>
                  <input
                    type="url"
                    value={webhookUrl}
                    onChange={(e) => setWebhookUrl(e.target.value)}
                    placeholder="https://hooks.slack.com/services/..."
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-200 font-mono"
                  />
                </div>
              )}

              {testResult && (
                <div className={`p-2.5 rounded text-xs flex items-start space-x-2 ${
                  testResult.success
                    ? "bg-emerald-950/40 border border-emerald-800/50 text-emerald-300"
                    : "bg-red-950/40 border border-red-800/50 text-red-300"
                }`}>
                  {testResult.success ? <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" /> : <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />}
                  <span>{testResult.message}</span>
                </div>
              )}

              <div className="flex items-center space-x-2 pt-2">
                <button
                  type="button"
                  onClick={handleTest}
                  disabled={testing}
                  className="flex-1 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 rounded-lg font-medium transition-colors"
                >
                  {testing ? "Testing..." : "Test Connection"}
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="flex-1 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg font-semibold transition-colors"
                >
                  {saving ? "Saving..." : "Save Credentials"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
