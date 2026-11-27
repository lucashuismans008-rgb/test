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
    <header className="h-16 bg-slate-900/90 border-b border-slate-800/80 px-6 flex items-center justify-between sticky top-0 z-30 backdrop-blur-md">
      {/* Search Input */}
      <div className="relative w-96 max-w-full">
        <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
        <input
          type="text"
          placeholder="Search CVEs, domains, IP addresses, incidents..."
          onChange={(e) => onSearch && onSearch(e.target.value)}
          className="w-full bg-slate-950/70 border border-slate-800 rounded-lg pl-9 pr-4 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500/50 transition-colors"
        />
      </div>

      {/* Action Indicators */}
      <div className="flex items-center space-x-4">
        {/* SOC Threat Status Indicator */}
        <div className="hidden md:flex items-center space-x-2 bg-slate-950/80 border border-slate-800 px-3 py-1.5 rounded-full text-xs">
          <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse"></span>
          <span className="text-slate-400 font-mono">SOC STATUS:</span>
          <span className="text-cyan-400 font-semibold tracking-wide">ACTIVE MONITORING</span>
        </div>

        {/* Active Incidents Badge */}
        {activeIncidentsCount > 0 && (
          <div className="hidden sm:flex items-center space-x-1.5 bg-red-950/40 border border-red-800/50 text-red-400 px-2.5 py-1 rounded-md text-xs font-medium">
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>{activeIncidentsCount} Active Incident{activeIncidentsCount > 1 ? "s" : ""}</span>
          </div>
        )}

        {/* Notifications Bell */}
        <div className="relative">
          <button
            onClick={() => setShowNotifications(!showNotifications)}
            className="p-2 rounded-lg bg-slate-800/60 hover:bg-slate-800 text-slate-300 hover:text-cyan-400 transition-colors relative"
            title="Notifications"
          >
            <Bell className="w-4 h-4" />
            {unreadCount > 0 && (
              <span className="absolute top-1.5 right-1.5 w-2 h-2 bg-cyan-400 rounded-full animate-ping"></span>
            )}
            {unreadCount > 0 && (
              <span className="absolute top-1.5 right-1.5 w-2 h-2 bg-cyan-400 rounded-full"></span>
            )}
          </button>

          {showNotifications && (
            <div className="absolute right-0 mt-2 w-80 bg-slate-900 border border-slate-800 rounded-xl shadow-2xl p-4 z-50 text-xs">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800 mb-3">
                <span className="font-semibold text-slate-200">Security Notifications</span>
                <button onClick={handleMarkAllRead} className="text-cyan-400 text-[10px] hover:underline cursor-pointer">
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
