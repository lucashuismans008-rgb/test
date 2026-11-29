import React, { useState, useEffect } from "react";
import { Bell, Search, LogOut, AlertTriangle, CheckCircle2 } from "lucide-react";
import { useAuth } from "../../context/AuthContext";
import { api } from "../../services/api";

interface HeaderProps {
  onSearch?: (q: string) => void;
  activeIncidentsCount?: number;
}

export const Header: React.FC<HeaderProps> = ({ onSearch, activeIncidentsCount = 1 }) => {
  const { user, logout } = useAuth();
  const [showNotifications, setShowNotifications] = useState(false);
  const [showUserMenu, setShowUserMenu] = useState(false);
  const [notifications, setNotifications] = useState<any[]>([]);

  const fetchNotifs = async () => {
    try {
      const data = await api.listNotifications();
      setNotifications(data);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    fetchNotifs();
  }, [showNotifications]);

  const handleMarkAllRead = async () => {
    try {
      await api.markAllNotificationsRead();
      fetchNotifs();
    } catch (e) {
      console.error(e);
    }
  };

  const unreadCount = notifications.filter((n) => !n.is_read).length;

  return (
    <header className="h-16 bg-slate-950/80 border-b border-slate-800/80 px-6 flex items-center justify-between sticky top-0 z-30 backdrop-blur-xl">
      {/* Search Input */}
      <div className="relative w-96 max-w-full">
        <Search className="w-4 h-4 text-purple-400 absolute left-3 top-1/2 -translate-y-1/2" />
        <input
          type="text"
          placeholder="Search CVEs, domains, endpoints, threats..."
          onChange={(e) => onSearch && onSearch(e.target.value)}
          className="w-full bg-slate-900/80 border border-slate-800/80 rounded-xl pl-9 pr-14 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-purple-500/60 focus:ring-1 focus:ring-purple-500/30 transition-all shadow-inner"
        />
        <span className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[10px] font-mono bg-slate-800/80 text-slate-400 px-1.5 py-0.5 rounded border border-slate-700/60 select-none">
          ⌘K
        </span>
      </div>

      {/* Action Indicators */}
      <div className="flex items-center space-x-3.5">
        {/* SOC Threat Status Indicator */}
        <div className="hidden md:flex items-center space-x-2 bg-gradient-to-r from-purple-950/40 to-slate-950/80 border border-purple-500/30 px-3.5 py-1.5 rounded-full text-xs shadow-sm shadow-purple-500/10">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse shadow-sm shadow-emerald-400"></span>
          <span className="text-slate-400 font-mono text-[11px]">SOC POSTURE:</span>
          <span className="bg-gradient-to-r from-emerald-400 to-cyan-400 bg-clip-text text-transparent font-bold tracking-wider text-[11px]">
            ACTIVE MONITORING
          </span>
        </div>

        {/* Active Incidents Badge */}
        {activeIncidentsCount > 0 && (
          <div className="hidden sm:flex items-center space-x-1.5 bg-red-950/50 border border-red-500/40 text-red-300 px-3 py-1.5 rounded-xl text-xs font-semibold shadow-sm shadow-red-900/20">
            <AlertTriangle className="w-3.5 h-3.5 text-red-400 animate-bounce" />
            <span>{activeIncidentsCount} Active Incident{activeIncidentsCount > 1 ? "s" : ""}</span>
          </div>
        )}

        {/* Notifications Bell */}
        <div className="relative">
          <button
            onClick={() => setShowNotifications(!showNotifications)}
            className="p-2 rounded-xl bg-slate-900/80 border border-slate-800 hover:border-purple-500/40 hover:bg-purple-950/20 text-slate-300 hover:text-purple-300 transition-all relative cursor-pointer"
            title="Notifications"
          >
            <Bell className="w-4 h-4" />
            {unreadCount > 0 && (
              <span className="absolute top-1.5 right-1.5 w-2 h-2 bg-purple-400 rounded-full animate-ping"></span>
            )}
            {unreadCount > 0 && (
              <span className="absolute top-1.5 right-1.5 w-2 h-2 bg-purple-500 rounded-full"></span>
            )}
          </button>

          {showNotifications && (
            <div className="absolute right-0 mt-3 w-80 bg-slate-900/95 backdrop-blur-2xl border border-slate-800/90 rounded-2xl shadow-2xl p-4 z-50 text-xs">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800 mb-3">
                <span className="font-semibold text-slate-100 flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-purple-400"></span>
                  Security Notifications
                </span>
                <button onClick={handleMarkAllRead} className="text-purple-400 text-[10px] hover:underline cursor-pointer font-medium">
                  Mark all read
                </button>
              </div>
              <div className="space-y-2.5 max-h-72 overflow-y-auto">
                {notifications.length > 0 ? (
                  notifications.map((n) => (
                    <div
                      key={n.id}
                      className={`p-2.5 rounded-lg border text-left ${
                        !n.is_read
                          ? "bg-slate-950/90 border-cyan-500/30"
                          : "bg-slate-950/40 border-slate-800/60 opacity-70"
                      }`}
                    >
                      <div className="flex items-center justify-between mb-0.5">
                        <span className={`font-semibold ${n.severity === "High" || n.severity === "Critical" ? "text-red-400" : "text-slate-300"}`}>
                          {n.title}
                        </span>
                        <span className="text-[9px] text-slate-500 font-mono">
                          {new Date(n.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                        </span>
                      </div>
                      <div className="text-slate-400 text-[11px] leading-relaxed">{n.message}</div>
                    </div>
                  ))
                ) : (
                  <div className="py-4 text-center text-slate-500 text-xs">No notifications.</div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* User Profile */}
        <div className="relative">
          <button
            onClick={() => setShowUserMenu(!showUserMenu)}
            className="flex items-center space-x-2.5 bg-slate-800/50 hover:bg-slate-800 border border-slate-700/60 px-3 py-1.5 rounded-lg text-xs transition-colors"
          >
            <div className="w-6 h-6 rounded-full bg-cyan-500/20 text-cyan-400 flex items-center justify-center font-bold text-[11px]">
              {user?.full_name ? user.full_name[0].toUpperCase() : "U"}
            </div>
            <div className="text-left hidden sm:block">
              <div className="font-medium text-slate-200 leading-tight">{user?.full_name || "Analyst"}</div>
              <div className="text-[10px] text-cyan-400">{user?.role || "SOC Analyst"}</div>
            </div>
          </button>

          {showUserMenu && (
            <div className="absolute right-0 mt-2 w-56 bg-slate-900 border border-slate-800 rounded-xl shadow-2xl p-2 z-50 text-xs">
              <div className="p-2 border-b border-slate-800 mb-1">
                <div className="font-medium text-slate-200">{user?.full_name}</div>
                <div className="text-slate-400 text-[11px] truncate">{user?.email}</div>
                <div className="mt-1 text-[10px] inline-block px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800/40">
                  {user?.organization_name || "CyberGuard SOC Enterprise"}
                </div>
              </div>
              <button
                onClick={logout}
                className="w-full flex items-center space-x-2 px-3 py-2 text-red-400 hover:bg-red-950/30 rounded-lg transition-colors mt-1"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Sign Out</span>
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
