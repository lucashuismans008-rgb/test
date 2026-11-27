import React, { useState, useEffect } from "react";
import { Settings, Shield, Key, Lock, CheckCircle2, AlertTriangle, RefreshCw, Smartphone } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { api } from "../services/api";

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const [settingsData, setSettingsData] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [strictSsrf, setStrictSsrf] = useState(true);
  const [enforceMfa, setEnforceMfa] = useState(false);
  const [alertEmail, setAlertEmail] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);

  // TOTP MFA setup state
  const [showMfaModal, setShowMfaModal] = useState(false);
  const [totpSecret, setTotpSecret] = useState<string | null>(null);
  const [totpUri, setTotpUri] = useState<string | null>(null);
  const [verifyCode, setVerifyCode] = useState("");
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [mfaSuccess, setMfaSuccess] = useState<string | null>(null);

  const fetchSettings = async () => {
    setLoading(true);
    try {
      const data = await api.getSettings();
      setSettingsData(data);
      setStrictSsrf(data.strict_ssrf ?? true);
      setEnforceMfa(data.enforce_mfa ?? false);
      setAlertEmail(data.alert_email || "");
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSettings();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSaveMessage(null);
    try {
      const updated = await api.updateSettings({
        strict_ssrf: strictSsrf,
        enforce_mfa: enforceMfa,
        alert_email: alertEmail
      });
      setSettingsData((prev: any) => ({ ...prev, ...updated }));
      setSaveMessage("Settings saved successfully.");
      setTimeout(() => setSaveMessage(null), 3500);
    } catch (err: any) {
      alert(err.message || "Failed to update settings");
    } finally {
      setSaving(false);
    }
  };

  const handleRegenerateToken = async () => {
    if (!confirm("Are you sure you want to regenerate the Windows Agent registration token? Existing agents using the old token will need updating.")) {
      return;
    }
    try {
      const updated = await api.updateSettings({ regenerate_token: true });
      setSettingsData((prev: any) => ({ ...prev, ...updated }));
    } catch (e) {
      console.error(e);
    }
  };

  const handleStartTotpSetup = async () => {
    setMfaError(null);
    setMfaSuccess(null);
    try {
      const res = await api.setupTotp();
      setTotpSecret(res.secret);
      setTotpUri(res.uri);
      setShowMfaModal(true);
    } catch (err: any) {
      alert(err.message || "Failed to start MFA setup");
    }
  };

  const handleVerifyTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaError(null);
    try {
      await api.verifyTotp(verifyCode);
      setMfaSuccess("Multi-Factor Authentication enabled successfully!");
      setTimeout(() => {
        setShowMfaModal(false);
        fetchSettings();
      }, 1500);
    } catch (err: any) {
      setMfaError(err.message || "Invalid verification code.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-800">
        <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
          <span>Security Platform Settings</span>
          <span className="text-[10px] bg-slate-800 text-slate-300 border border-slate-700 px-2 py-0.5 rounded font-mono">
            ORGANIZATION CONFIG
          </span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Configure multi-factor authentication, network scan scope restrictions, and notification rules.
        </p>
      </div>

      <div className="space-y-5 max-w-2xl">
        {/* Organization Information */}
        <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-3">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center space-x-2">
            <Shield className="w-4 h-4 text-cyan-400" />
            <span>Organization Profile</span>
          </h2>
          <div className="space-y-2 text-xs">
            <div>
              <span className="text-slate-400">Organization Name:</span>
              <span className="ml-2 font-semibold text-slate-200">{settingsData?.organization_name || user?.organization_name || "CyberGuard Global SOC"}</span>
            </div>
            <div>
              <span className="text-slate-400">Administrator Contact:</span>
              <span className="ml-2 font-mono text-slate-200">{user?.email}</span>
            </div>
          </div>
        </div>

        {/* Windows Agent Registration Token */}
        <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200 flex items-center space-x-2">
              <Key className="w-4 h-4 text-cyan-400" />
              <span>Windows Agent Provisioning Token</span>
            </h2>
            <button
              onClick={handleRegenerateToken}
              className="text-[11px] text-cyan-400 hover:underline cursor-pointer"
            >
              Regenerate Token
            </button>
          </div>
          <p className="text-xs text-slate-400">
            Workstations must supply this token during initial registration to link telemetry to this organization.
          </p>
          <div className="p-2.5 rounded bg-slate-950 border border-slate-800 font-mono text-xs text-cyan-400 select-all font-bold">
            {settingsData?.agent_registration_token || "cg-win-agent-token-alpha"}
          </div>
        </div>

        {/* Security Controls Form */}
        <form onSubmit={handleSave} className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-4">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center space-x-2">
            <Lock className="w-4 h-4 text-cyan-400" />
            <span>Defensive Safeguards & Policies</span>
          </h2>

          <div className="flex items-center justify-between p-3 bg-slate-950 rounded-lg border border-slate-800 text-xs">
            <div>
              <div className="font-semibold text-slate-200">Strict SSRF & Private IP Restriction</div>
              <div className="text-slate-500 text-[11px]">Blocks loopback (127.0.0.1) and private RFC 1918 scans on public scanners.</div>
            </div>
            <input
              type="checkbox"
              checked={strictSsrf}
              onChange={(e) => setStrictSsrf(e.target.checked)}
              className="rounded bg-slate-900 border-slate-700 text-cyan-500"
            />
          </div>

          <div className="flex items-center justify-between p-3 bg-slate-950 rounded-lg border border-slate-800 text-xs">
            <div>
              <div className="font-semibold text-slate-200">Enforce Organization-wide MFA (TOTP)</div>
              <div className="text-slate-500 text-[11px]">Require time-based one-time passwords for all team analyst accounts.</div>
            </div>
            <input
              type="checkbox"
              checked={enforceMfa}
              onChange={(e) => setEnforceMfa(e.target.checked)}
              className="rounded bg-slate-900 border-slate-700 text-cyan-500"
            />
          </div>

          <div>
            <label className="text-[11px] text-slate-400 block mb-1">SOC Alert Notification Email</label>
            <input
              type="email"
              value={alertEmail}
              onChange={(e) => setAlertEmail(e.target.value)}
              placeholder="soc-alerts@organization.com"
              className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-xs text-slate-200 font-mono"
            />
          </div>

          {saveMessage && (
            <div className="p-2.5 rounded bg-emerald-950/40 border border-emerald-800/50 text-emerald-300 text-xs flex items-center space-x-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{saveMessage}</span>
            </div>
          )}

          <div className="flex items-center justify-between pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={handleStartTotpSetup}
              className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-cyan-300 rounded-lg text-xs font-medium transition-colors"
            >
              <Smartphone className="w-3.5 h-3.5" />
              <span>{settingsData?.user_totp_enabled ? "Re-configure Personal MFA" : "Activate Personal MFA"}</span>
            </button>

            <button
              type="submit"
              disabled={saving}
              className="px-5 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-semibold shadow-lg shadow-cyan-500/20"
            >
              {saving ? "Saving Changes..." : "Save Settings"}
            </button>
          </div>
        </form>
      </div>

      {/* TOTP Setup Modal */}
      {showMfaModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-md w-full p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <span className="font-bold text-slate-200 text-sm">Configure Multi-Factor Authentication</span>
              <button onClick={() => setShowMfaModal(false)} className="text-slate-400 hover:text-slate-200 text-xs">✕</button>
            </div>
            <p className="text-xs text-slate-400">
              Scan this secret into your authenticator app (Google Authenticator, Microsoft Authenticator, or 1Password):
            </p>
            <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 text-center font-mono text-sm text-cyan-400 select-all font-bold tracking-wider">
              {totpSecret}
            </div>
            <form onSubmit={handleVerifyTotp} className="space-y-3 text-xs">
              <div>
                <label className="text-slate-400 block mb-1">Enter 6-Digit Authenticator Code</label>
                <input
                  type="text"
                  maxLength={6}
                  value={verifyCode}
                  onChange={(e) => setVerifyCode(e.target.value)}
                  placeholder="000000"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-center text-slate-200 font-mono text-base tracking-widest"
                  required
                />
              </div>

              {mfaError && (
                <div className="p-2.5 rounded bg-red-950/40 border border-red-800/50 text-red-300 text-xs flex items-center space-x-1.5">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{mfaError}</span>
                </div>
              )}

              {mfaSuccess && (
                <div className="p-2.5 rounded bg-emerald-950/40 border border-emerald-800/50 text-emerald-300 text-xs flex items-center space-x-1.5">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>{mfaSuccess}</span>
                </div>
              )}

              <button
                type="submit"
                className="w-full py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg font-semibold"
              >
                Verify & Activate MFA
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
