import React, { useState } from "react";
import { Shield, Lock, Mail, User, AlertCircle, CheckCircle2 } from "lucide-react";
import { useAuth } from "../context/AuthContext";

export const LoginPage: React.FC = () => {
  const { login, register } = useAuth();
  const [isRegister, setIsRegister] = useState(false);
  const [email, setEmail] = useState("admin@cyberguard.io");
  const [password, setPassword] = useState("CyberGuard2026!#");
  const [fullName, setFullName] = useState("Lead SOC Architect");
  const [orgName, setOrgName] = useState("CyberGuard SOC Enterprise");
  const [totpCode, setTotpCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      if (isRegister) {
        await register(email, password, fullName, orgName);
      } else {
        await login(email, password, totpCode || undefined);
      }
    } catch (err: any) {
      setError(err.message || "Authentication failed. Check credentials.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#080d1a] flex items-center justify-center p-4">
      <div className="max-w-md w-full bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl p-8 space-y-6">
        {/* Brand */}
        <div className="text-center space-y-2">
          <div className="w-12 h-12 rounded-xl bg-gradient-to-tr from-cyan-600 to-blue-600 flex items-center justify-center text-white mx-auto shadow-lg shadow-cyan-500/20">
            <Shield className="w-7 h-7 text-cyan-200" />
          </div>
          <h1 className="text-2xl font-black tracking-widest text-slate-100 uppercase">CYBERGUARD</h1>
          <p className="text-xs text-slate-400 font-mono">ENTERPRISE CYBERSECURITY PLATFORM</p>
        </div>

        {/* Form Switch */}
        <div className="flex border-b border-slate-800 pb-2 text-xs font-semibold">
          <button
            onClick={() => { setIsRegister(false); setError(null); }}
            className={`flex-1 py-1 text-center transition-colors ${
              !isRegister ? "text-cyan-400 border-b-2 border-cyan-400 pb-2" : "text-slate-500 hover:text-slate-300"
            }`}
          >
            Sign In
          </button>
          <button
            onClick={() => { setIsRegister(true); setError(null); }}
            className={`flex-1 py-1 text-center transition-colors ${
              isRegister ? "text-cyan-400 border-b-2 border-cyan-400 pb-2" : "text-slate-500 hover:text-slate-300"
            }`}
          >
            Register Organization
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 text-xs">
          {isRegister && (
            <>
              <div>
                <label className="text-slate-400 block mb-1 font-medium">Full Name</label>
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-cyan-500/50"
                  required
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1 font-medium">Organization Name</label>
                <input
                  type="text"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-cyan-500/50"
                  required
                />
              </div>
            </>
          )}

          <div>
            <label className="text-slate-400 block mb-1 font-medium">Email Address</label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-200 font-mono focus:outline-none focus:border-cyan-500/50"
              required
            />
          </div>

          <div>
            <label className="text-slate-400 block mb-1 font-medium">Password (Argon2 Hashed)</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-cyan-500/50"
              required
            />
          </div>

          {!isRegister && (
            <div>
              <label className="text-slate-400 block mb-1 font-medium">TOTP Multi-Factor Code (Optional)</label>
              <input
                type="text"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="6-digit authenticator code (if enabled)"
                className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-200 font-mono focus:outline-none focus:border-cyan-500/50"
              />
            </div>
          )}

          {error && (
            <div className="p-3 rounded-lg bg-red-950/40 border border-red-800/50 text-red-400 flex items-center space-x-2">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white rounded-lg font-bold transition-all shadow-lg shadow-cyan-500/20"
          >
            {loading ? "Authenticating..." : isRegister ? "Create Organization & Account" : "Authenticate to SOC"}
          </button>
        </form>

        <div className="pt-2 text-center text-[11px] text-slate-500">
          Default seed credentials: <code className="text-cyan-400 font-mono">admin@cyberguard.io</code> / <code className="text-cyan-400 font-mono">CyberGuard2026!#</code>
        </div>
      </div>
    </div>
  );
};
