import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { motion } from "framer-motion";
import { FileText, Download, Trash2, Search, ExternalLink } from "lucide-react";
import { listScans, deleteScan, listReports, deleteReport, reportDownloadUrl } from "../services/api";
import { EmptyState, LoadingSkeleton } from "../components/UI";
import { useToast } from "../components/Toast";

export default function Reports() {
  const [scans, setScans] = useState([]);
  const [reports, setReports] = useState([]);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const { notify } = useToast();

  async function load() {
    setLoading(true);
    const [scansRes, reportsRes] = await Promise.all([listScans(query), listReports()]);
    setScans(scansRes.data);
    setReports(reportsRes.data);
    setLoading(false);
  }

  useEffect(() => {
    const t = setTimeout(load, 250);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query]);

  async function handleDeleteScan(id) {
    await deleteScan(id);
    notify("Scan deleted", "success");
    load();
  }

  async function handleDeleteReport(id) {
    await deleteReport(id);
    notify("Report deleted", "success");
    load();
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Scan History & Reports</h1>
          <p className="text-sm text-slate-400 mt-1">Browse past scans and download generated PDF reports</p>
        </div>
        <div className="relative">
          <Search size={16} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-500" />
          <input
            className="input-field pl-10 w-64"
            placeholder="Search by URL..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>

      <div className="glass-card p-6">
        <h3 className="text-sm font-semibold text-slate-300 mb-4">Scan History</h3>
        {loading ? (
          <LoadingSkeleton className="h-40" />
        ) : scans.length === 0 ? (
          <EmptyState icon={FileText} title="No scans found" description="Run a scan to see history here." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-slate-500 border-b border-white/[0.06]">
                  <th className="py-2 font-medium">Target</th>
                  <th className="py-2 font-medium">Status</th>
                  <th className="py-2 font-medium">Score</th>
                  <th className="py-2 font-medium">Issues</th>
                  <th className="py-2 font-medium">Date</th>
                  <th className="py-2 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((scan, i) => (
                  <motion.tr
                    key={scan.id}
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    transition={{ delay: i * 0.02 }}
                    className="border-b border-white/[0.03] hover:bg-white/[0.02]"
                  >
                    <td className="py-3 text-slate-200 max-w-xs truncate">{scan.target_url}</td>
                    <td className="py-3 text-slate-400 capitalize">{scan.status}</td>
                    <td className="py-3 text-slate-300">{scan.security_score ?? "—"}</td>
                    <td className="py-3 text-slate-400">
                      {(scan.critical_count || 0) + (scan.high_count || 0) + (scan.medium_count || 0) + (scan.low_count || 0)}
                    </td>
                    <td className="py-3 text-slate-500">{scan.started_at}</td>
                    <td className="py-3 text-right flex justify-end gap-3">
                      <Link to={`/results/${scan.id}`} className="text-accent-purple hover:underline text-xs flex items-center gap-1">
                        <ExternalLink size={12} /> View
                      </Link>
                      <button onClick={() => handleDeleteScan(scan.id)} className="text-red-400 hover:text-red-300 text-xs flex items-center gap-1">
                        <Trash2 size={12} /> Delete
                      </button>
                    </td>
                  </motion.tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="glass-card p-6">
        <h3 className="text-sm font-semibold text-slate-300 mb-4">Generated PDF Reports</h3>
        {reports.length === 0 ? (
          <EmptyState icon={FileText} title="No reports generated yet" description="Generate a PDF from any scan's results page." />
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {reports.map((r) => (
              <div key={r.id} className="glass-panel p-4 flex flex-col gap-3">
                <div className="flex items-center gap-2">
                  <div className="p-2 rounded-lg bg-red-500/10">
                    <FileText size={18} className="text-red-400" />
                  </div>
                  <div className="min-w-0">
                    <p className="text-sm text-slate-100 truncate">{r.target_url}</p>
                    <p className="text-[11px] text-slate-500">{r.created_at}</p>
                  </div>
                </div>
                <div className="flex gap-2">
                  <a href={reportDownloadUrl(r.id)} target="_blank" rel="noreferrer" className="btn-secondary flex-1 flex items-center justify-center gap-1.5 text-xs py-2">
                    <Download size={13} /> Download
                  </a>
                  <button onClick={() => handleDeleteReport(r.id)} className="btn-danger flex items-center justify-center px-3 py-2">
                    <Trash2 size={13} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
