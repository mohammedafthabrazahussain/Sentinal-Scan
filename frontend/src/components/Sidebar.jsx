import { NavLink } from "react-router-dom";
import { ShieldCheck, LayoutDashboard, Radar, FileText, LogOut, Bug } from "lucide-react";
import { useAuth } from "../hooks/useAuth";

const links = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard },
  { to: "/scan", label: "Scan", icon: Radar },
  { to: "/reports", label: "Reports", icon: FileText },
];

export default function Sidebar() {
  const { logout, user } = useAuth();

  return (
    <aside className="w-64 shrink-0 h-screen sticky top-0 flex flex-col glass-panel border-r border-white/[0.06] rounded-none">
      <div className="flex items-center gap-2 px-6 py-6 border-b border-white/[0.06]">
        <div className="p-2 rounded-xl bg-gradient-to-br from-accent-blue to-accent-purple shadow-glow">
          <ShieldCheck size={22} className="text-white" />
        </div>
        <div>
          <p className="font-bold text-white leading-tight tracking-tight">SentinelScan</p>
          <p className="text-[11px] text-slate-400">Vulnerability Scanner</p>
        </div>
      </div>

      <nav className="flex-1 px-3 py-6 space-y-1">
        {links.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === "/"}
            className={({ isActive }) =>
              `flex items-center gap-3 px-4 py-3 rounded-xl text-sm font-medium transition-all ${
                isActive
                  ? "bg-gradient-to-r from-accent-blue/20 to-accent-purple/20 text-white border border-accent-purple/30"
                  : "text-slate-400 hover:text-white hover:bg-white/5"
              }`
            }
          >
            <Icon size={18} />
            {label}
          </NavLink>
        ))}
      </nav>

      <div className="px-3 pb-3">
        <div className="glass-card p-3 mb-2 flex items-center gap-2 text-xs text-amber-300/90 border-amber-500/20">
          <Bug size={14} className="shrink-0" />
          <span>Authorized testing only. Never scan systems you don't own or have written permission to test.</span>
        </div>
      </div>

      <div className="px-6 py-4 border-t border-white/[0.06] flex items-center justify-between">
        <div>
          <p className="text-sm font-medium text-white">{user || "analyst"}</p>
          <p className="text-xs text-slate-500">Security Analyst</p>
        </div>
        <button
          onClick={logout}
          className="p-2 rounded-lg text-slate-400 hover:text-red-400 hover:bg-red-500/10 transition-colors"
          title="Log out"
        >
          <LogOut size={18} />
        </button>
      </div>
    </aside>
  );
}
