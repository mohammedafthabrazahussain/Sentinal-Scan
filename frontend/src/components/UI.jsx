import { motion } from "framer-motion";

const SEVERITY_STYLES = {
  Critical: "text-severity-critical border-severity-critical/30 bg-severity-critical/10",
  High: "text-severity-high border-severity-high/30 bg-severity-high/10",
  Medium: "text-severity-medium border-severity-medium/30 bg-severity-medium/10",
  Low: "text-severity-low border-severity-low/30 bg-severity-low/10",
  Info: "text-severity-info border-severity-info/30 bg-severity-info/10",
};

export function SeverityBadge({ severity }) {
  return <span className={`severity-badge ${SEVERITY_STYLES[severity] || SEVERITY_STYLES.Info}`}>{severity}</span>;
}

export function StatCard({ icon: Icon, label, value, accent = "from-accent-blue to-accent-purple", delay = 0 }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay, duration: 0.35 }}
      className="glass-card p-5 flex items-center gap-4"
    >
      <div className={`p-3 rounded-xl bg-gradient-to-br ${accent} shadow-glow`}>
        <Icon size={20} className="text-white" />
      </div>
      <div>
        <p className="text-2xl font-bold text-white leading-tight">{value}</p>
        <p className="text-xs text-slate-400">{label}</p>
      </div>
    </motion.div>
  );
}

export function ScoreRing({ score = 0, size = 120 }) {
  const radius = (size - 12) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;
  const color = score >= 80 ? "#22c55e" : score >= 60 ? "#eab308" : score >= 40 ? "#f97316" : "#ef4444";

  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={radius} stroke="rgba(255,255,255,0.08)" strokeWidth="10" fill="none" />
        <motion.circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke={color}
          strokeWidth="10"
          fill="none"
          strokeLinecap="round"
          strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={{ strokeDashoffset: offset }}
          transition={{ duration: 1, ease: "easeOut" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-bold text-white">{score}</span>
        <span className="text-[10px] text-slate-400 uppercase tracking-wide">Score</span>
      </div>
    </div>
  );
}

export function ProgressBar({ value = 0, animated = true }) {
  return (
    <div className="w-full h-2.5 rounded-full bg-white/5 overflow-hidden relative">
      <motion.div
        className="h-full rounded-full bg-gradient-to-r from-accent-blue to-accent-purple"
        initial={{ width: 0 }}
        animate={{ width: `${value}%` }}
        transition={{ duration: 0.4 }}
      />
      {animated && value > 0 && value < 100 && (
        <div className="absolute inset-y-0 left-0 w-1/4 bg-white/20 animate-scan-sweep" />
      )}
    </div>
  );
}

export function LogConsole({ logs = [] }) {
  return (
    <div className="glass-panel p-4 h-64 overflow-y-auto font-mono text-xs space-y-1">
      {logs.length === 0 && <p className="text-slate-500">Waiting for scan to start...</p>}
      {logs.map((line, i) => (
        <motion.p
          key={i}
          initial={{ opacity: 0, x: -6 }}
          animate={{ opacity: 1, x: 0 }}
          className="text-slate-300"
        >
          <span className="text-accent-cyan">$</span> {line}
        </motion.p>
      ))}
    </div>
  );
}

export function LoadingSkeleton({ className = "" }) {
  return <div className={`animate-pulse bg-white/5 rounded-xl ${className}`} />;
}

export function EmptyState({ icon: Icon, title, description, action }) {
  return (
    <div className="glass-card p-12 flex flex-col items-center text-center gap-3">
      {Icon && (
        <div className="p-4 rounded-2xl bg-white/5">
          <Icon size={28} className="text-slate-400" />
        </div>
      )}
      <p className="text-white font-semibold">{title}</p>
      <p className="text-sm text-slate-400 max-w-sm">{description}</p>
      {action}
    </div>
  );
}
