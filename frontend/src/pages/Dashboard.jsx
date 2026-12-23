import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Doughnut, Bar } from "react-chartjs-2";
import {
  Chart as ChartJS, ArcElement, BarElement, CategoryScale, LinearScale, Tooltip, Legend,
} from "chart.js";
import { motion } from "framer-motion";
import { Radar, ShieldAlert, ShieldHalf, ShieldX, Gauge, ScanLine, Clock } from "lucide-react";
import { getDashboardStats } from "../services/api";
import { StatCard, LoadingSkeleton, EmptyState } from "../components/UI";

ChartJS.register(ArcElement, BarElement, CategoryScale, LinearScale, Tooltip, Legend);

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getDashboardStats()
      .then((res) => setStats(res.data))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="space-y-6">
        <LoadingSkeleton className="h-8 w-64" />
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          {[...Array(4)].map((_, i) => <LoadingSkeleton key={i} className="h-24" />)}
        </div>
        <LoadingSkeleton className="h-80" />
      </div>
    );
  }

  const severityData = {
    labels: ["Critical", "High", "Medium", "Low"],
    datasets: [
      {
        data: [stats.critical, stats.high, stats.medium, stats.low],
        backgroundColor: ["#ef4444", "#f97316", "#eab308", "#3b82f6"],
        borderWidth: 0,
      },
    ],
  };

  const barData = {
    labels: ["Critical", "High", "Medium", "Low"],
    datasets: [
      {
        label: "Issues found",
        data: [stats.critical, stats.high, stats.medium, stats.low],
        backgroundColor: ["#ef4444", "#f97316", "#eab308", "#3b82f6"],
        borderRadius: 6,
      },
    ],
  };

  const chartOptions = {
    plugins: { legend: { labels: { color: "#94a3b8" } } },
    scales: {
      x: { ticks: { color: "#64748b" }, grid: { color: "rgba(255,255,255,0.05)" } },
      y: { ticks: { color: "#64748b" }, grid: { color: "rgba(255,255,255,0.05)" } },
    },
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Security Dashboard</h1>
          <p className="text-sm text-slate-400 mt-1">Overview of scans and vulnerability posture</p>
        </div>
        <Link to="/scan" className="btn-primary flex items-center gap-2">
          <Radar size={16} /> New Scan
        </Link>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard icon={ScanLine} label="Total Scans" value={stats.total_scans} delay={0} />
        <StatCard icon={ShieldX} label="Critical Issues" value={stats.critical} accent="from-red-500 to-orange-500" delay={0.05} />
        <StatCard icon={ShieldAlert} label="High Issues" value={stats.high} accent="from-orange-500 to-amber-500" delay={0.1} />
        <StatCard icon={Gauge} label="Avg. Security Score" value={`${stats.average_score}%`} accent="from-emerald-500 to-teal-500" delay={0.15} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-card p-6 lg:col-span-1">
          <h3 className="text-sm font-semibold text-slate-300 mb-4">Severity Distribution</h3>
          {stats.critical + stats.high + stats.medium + stats.low > 0 ? (
            <Doughnut data={severityData} options={{ plugins: { legend: { labels: { color: "#94a3b8" } } } }} />
          ) : (
            <p className="text-sm text-slate-500 text-center py-12">No findings yet — run a scan to populate charts.</p>
          )}
        </div>
        <div className="glass-card p-6 lg:col-span-2">
          <h3 className="text-sm font-semibold text-slate-300 mb-4">Vulnerability Count by Severity</h3>
          <Bar data={barData} options={chartOptions} />
        </div>
      </div>

      <div className="glass-card p-6">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-slate-300">Recent Scans</h3>
          <Link to="/reports" className="text-xs text-accent-purple hover:underline">View all</Link>
        </div>

        {stats.recent_scans.length === 0 ? (
          <EmptyState
            icon={ShieldHalf}
            title="No scans yet"
            description="Start your first scan to see results, charts, and history here."
            action={<Link to="/scan" className="btn-primary mt-2">Start a Scan</Link>}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-slate-500 border-b border-white/[0.06]">
                  <th className="py-2 font-medium">Target</th>
                  <th className="py-2 font-medium">Status</th>
                  <th className="py-2 font-medium">Score</th>
                  <th className="py-2 font-medium">Started</th>
                  <th className="py-2 font-medium"></th>
                </tr>
              </thead>
              <tbody>
                {stats.recent_scans.map((scan, i) => (
                  <motion.tr
                    key={scan.id}
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    transition={{ delay: i * 0.03 }}
                    className="border-b border-white/[0.03] hover:bg-white/[0.02]"
                  >
                    <td className="py-3 text-slate-200 max-w-xs truncate">{scan.target_url}</td>
                    <td className="py-3">
                      <StatusPill status={scan.status} />
                    </td>
                    <td className="py-3 text-slate-300">{scan.security_score ?? "—"}</td>
                    <td className="py-3 text-slate-500 flex items-center gap-1">
                      <Clock size={12} /> {scan.started_at}
                    </td>
                    <td className="py-3 text-right">
                      <Link to={`/results/${scan.id}`} className="text-accent-purple text-xs hover:underline">
                        View →
                      </Link>
                    </td>
                  </motion.tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

function StatusPill({ status }) {
  const styles = {
    completed: "bg-emerald-500/10 text-emerald-400 border-emerald-500/20",
    running: "bg-accent-blue/10 text-accent-blue border-accent-blue/20",
    failed: "bg-red-500/10 text-red-400 border-red-500/20",
    stopped: "bg-slate-500/10 text-slate-400 border-slate-500/20",
  };
  return <span className={`severity-badge ${styles[status] || styles.stopped}`}>{status}</span>;
}
