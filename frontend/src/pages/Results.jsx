import { useEffect, useState } from "react";
import { useParams, Link } from "react-router-dom";
import { Doughnut } from "react-chartjs-2";
import { Chart as ChartJS, ArcElement, Tooltip, Legend } from "chart.js";
import { motion } from "framer-motion";
import { Download, ArrowLeft, Globe, Clock, FileSearch, ListChecks } from "lucide-react";
import { getScan, generateReport, reportDownloadUrl } from "../services/api";
import { ScoreRing, SeverityBadge, LoadingSkeleton, EmptyState } from "../components/UI";
import { useToast } from "../components/Toast";

ChartJS.register(ArcElement, Tooltip, Legend);

const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"];

export default function Results() {
  const { scanId } = useParams();
  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState("All");
  const [generating, setGenerating] = useState(false);
  const { notify } = useToast();

  useEffect(() => {
    getScan(scanId)
      .then((res) => setScan(res.data))
      .finally(() => setLoading(false));
  }, [scanId]);

  async function handleDownload() {
    setGenerating(true);
    try {
      const res = await generateReport(scanId);
      window.open(reportDownloadUrl(res.data.report_id), "_blank");
      notify("Report generated", "success");
    } catch {
      notify("Failed to generate report", "error");
    } finally {
      setGenerating(false);
    }
  }

  if (loading) {
    return (
      <div className="space-y-6">
        <LoadingSkeleton className="h-8 w-64" />
        <LoadingSkeleton className="h-40" />
        <LoadingSkeleton className="h-96" />
      </div>
    );
  }

  if (!scan) {
    return <EmptyState icon={FileSearch} title="Scan not found" description="This scan may have been deleted." />;
  }

  const findings = scan.findings || [];
  const filtered = filter === "All" ? findings : findings.filter((f) => f.severity === filter);

  const counts = SEVERITY_ORDER.reduce((acc, sev) => {
    acc[sev] = findings.filter((f) => f.severity === sev).length;
    return acc;
  }, {});

  const SEVERITY_COLORS = { Critical: "#ef4444", High: "#f97316", Medium: "#eab308", Low: "#3b82f6", Info: "#6b7280" };
  const activeSeverities = SEVERITY_ORDER.filter((s) => counts[s] > 0);
  const doughnutData = {
    labels: activeSeverities,
    datasets: [
      {
        data: activeSeverities.map((s) => counts[s]),
        backgroundColor: activeSeverities.map((s) => SEVERITY_COLORS[s]),
        borderWidth: 0,
      },
    ],
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <Link to="/" className="text-xs text-slate-400 hover:text-white flex items-center gap-1 mb-2">
            <ArrowLeft size={12} /> Back to dashboard
          </Link>
          <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            <Globe size={20} className="text-accent-purple" /> {scan.target_url}
          </h1>
          <p className="text-sm text-slate-400 mt-1 flex items-center gap-1">
            <Clock size={12} /> {scan.started_at} · {(scan.duration_seconds || 0).toFixed(1)}s · {scan.pages_crawled} page(s) crawled
          </p>
        </div>
        <button onClick={handleDownload} disabled={generating} className="btn-primary flex items-center gap-2">
          <Download size={16} /> {generating ? "Generating..." : "Export PDF Report"}
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-card p-6 flex flex-col items-center justify-center gap-3">
          <ScoreRing score={scan.security_score ?? 0} size={140} />
          <p className="text-xs text-slate-400">Overall Security Score</p>
        </div>

        <div className="glass-card p-6 lg:col-span-2">
          <h3 className="text-sm font-semibold text-slate-300 mb-4">Risk Meter</h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            {["Critical", "High", "Medium", "Low"].map((sev) => (
              <div key={sev} className="glass-panel p-4 text-center">
                <p className="text-2xl font-bold text-white">{counts[sev] || 0}</p>
                <SeverityBadge severity={sev} />
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-card p-6">
          <h3 className="text-sm font-semibold text-slate-300 mb-4">Severity Distribution</h3>
          {findings.length > 0 ? (
            <Doughnut data={doughnutData} options={{ plugins: { legend: { labels: { color: "#94a3b8" } } } }} />
          ) : (
            <p className="text-sm text-slate-500 text-center py-12">No issues found 🎉</p>
          )}
        </div>

        <div className="glass-card p-6 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-slate-300 flex items-center gap-2">
              <ListChecks size={16} /> Findings
            </h3>
            <div className="flex gap-1.5 flex-wrap">
              {["All", ...SEVERITY_ORDER].map((s) => (
                <button
                  key={s}
                  onClick={() => setFilter(s)}
                  className={`text-xs px-3 py-1.5 rounded-lg transition-colors ${
                    filter === s ? "bg-accent-purple/20 text-white border border-accent-purple/40" : "text-slate-400 hover:bg-white/5"
                  }`}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>

          {filtered.length === 0 ? (
            <p className="text-sm text-slate-500 text-center py-12">No findings match this filter.</p>
          ) : (
            <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
              <table className="w-full text-sm">
                <thead className="sticky top-0 bg-base-800/95">
                  <tr className="text-left text-slate-500 border-b border-white/[0.06]">
                    <th className="py-2 font-medium">Vulnerability</th>
                    <th className="py-2 font-medium">Severity</th>
                    <th className="py-2 font-medium">Affected</th>
                    <th className="py-2 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((f, i) => (
                    <motion.tr
                      key={f.id}
                      initial={{ opacity: 0 }}
                      animate={{ opacity: 1 }}
                      transition={{ delay: i * 0.02 }}
                      className="border-b border-white/[0.03] hover:bg-white/[0.02] align-top"
                    >
                      <td className="py-3 pr-4">
                        <p className="text-slate-100 font-medium">{f.vulnerability}</p>
                        <p className="text-xs text-slate-500 mt-0.5 max-w-md">{f.description}</p>
                      </td>
                      <td className="py-3"><SeverityBadge severity={f.severity} /></td>
                      <td className="py-3 text-slate-400 text-xs max-w-[200px] truncate">{f.affected_url || "—"}</td>
                      <td className="py-3 text-xs text-slate-400 capitalize">{f.status}</td>
                    </motion.tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {findings.length > 0 && (
        <div className="glass-card p-6">
          <h3 className="text-sm font-semibold text-slate-300 mb-4">Recommendations</h3>
          <div className="space-y-4">
            {findings.slice(0, 6).map((f) => (
              <div key={f.id} className="glass-panel p-4">
                <div className="flex items-center gap-2 mb-1">
                  <SeverityBadge severity={f.severity} />
                  <p className="font-medium text-white text-sm">{f.vulnerability}</p>
                </div>
                <p className="text-xs text-slate-400 mb-1"><b className="text-slate-300">Fix:</b> {f.recommendation}</p>
                <p className="text-[11px] text-slate-500">{f.owasp_ref}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
