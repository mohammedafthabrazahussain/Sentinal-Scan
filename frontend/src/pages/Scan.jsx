import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { motion } from "framer-motion";
import { Play, Square, Trash2, Radar, AlertTriangle } from "lucide-react";
import { createScan, getScan, stopScan } from "../services/api";
import { ProgressBar, LogConsole } from "../components/UI";
import { useToast } from "../components/Toast";

const SCAN_STAGES = [
  "Starting scan", "Crawling site", "Testing forms for SQL Injection", "Testing forms for reflected XSS",
  "Checking for open redirect", "Checking security headers", "Checking cookie security",
  "Enumerating common sensitive paths", "Scanning common ports", "Checking SSL/TLS", "Enumerating HTTP methods",
];

export default function Scan() {
  const [url, setUrl] = useState("");
  const [scanId, setScanId] = useState(null);
  const [status, setStatus] = useState("idle"); // idle | running | completed | failed | stopped
  const [logs, setLogs] = useState([]);
  const [confirmAuth, setConfirmAuth] = useState(false);
  const pollRef = useRef(null);
  const navigate = useNavigate();
  const { notify } = useToast();

  useEffect(() => () => clearInterval(pollRef.current), []);

  const progress = (() => {
    if (status === "idle") return 0;
    if (status !== "running") return 100;
    const lastLog = logs[logs.length - 1] || "";
    const stageIdx = SCAN_STAGES.findIndex((s) => lastLog.includes(s));
    return Math.min(95, ((stageIdx + 1) / SCAN_STAGES.length) * 100 || 8);
  })();

  async function handleStart() {
    if (!url.trim()) return notify("Enter a target URL first", "error");
    if (!confirmAuth) return notify("Please confirm you're authorized to scan this target", "error");

    setStatus("running");
    setLogs([]);
    try {
      const res = await createScan(url.trim());
      setScanId(res.data.scan_id);
      pollRef.current = setInterval(() => poll(res.data.scan_id), 1200);
    } catch (err) {
      setStatus("failed");
      notify(err.response?.data?.error || "Failed to start scan", "error");
    }
  }

  async function poll(id) {
    try {
      const res = await getScan(id);
      setLogs(res.data.logs || []);
      if (res.data.status !== "running") {
        clearInterval(pollRef.current);
        setStatus(res.data.status);
        if (res.data.status === "completed") notify("Scan completed successfully", "success");
      }
    } catch {
      clearInterval(pollRef.current);
    }
  }

  async function handleStop() {
    if (!scanId) return;
    await stopScan(scanId);
    notify("Stopping scan...", "info");
  }

  function handleClear() {
    clearInterval(pollRef.current);
    setUrl("");
    setScanId(null);
    setStatus("idle");
    setLogs([]);
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">New Scan</h1>
        <p className="text-sm text-slate-400 mt-1">Enter a target URL to run an automated security assessment</p>
      </div>

      <div className="glass-card p-6 space-y-4">
        <label className="text-xs font-medium text-slate-400">Target URL</label>
        <div className="relative">
          <Radar size={18} className="absolute left-4 top-1/2 -translate-y-1/2 text-slate-500" />
          <input
            className="input-field pl-11 text-base"
            placeholder="https://example.com"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            disabled={status === "running"}
          />
        </div>

        <label className="flex items-start gap-2 text-xs text-amber-300/90 bg-amber-500/5 border border-amber-500/20 rounded-xl px-4 py-3 cursor-pointer">
          <input
            type="checkbox"
            checked={confirmAuth}
            onChange={(e) => setConfirmAuth(e.target.checked)}
            className="mt-0.5 rounded border-white/20 bg-transparent text-amber-400"
            disabled={status === "running"}
          />
          <span>
            <AlertTriangle size={13} className="inline mr-1 -mt-0.5" />
            I own this target or have explicit written authorization to test it. I understand
            unauthorized scanning may violate laws or terms of service.
          </span>
        </label>

        <div className="flex flex-wrap gap-3">
          <button onClick={handleStart} disabled={status === "running"} className="btn-primary flex items-center gap-2">
            <Play size={16} /> Start Scan
          </button>
          <button onClick={handleStop} disabled={status !== "running"} className="btn-secondary flex items-center gap-2">
            <Square size={16} /> Stop Scan
          </button>
          <button onClick={handleClear} disabled={status === "running"} className="btn-danger flex items-center gap-2">
            <Trash2 size={16} /> Clear
          </button>
          {scanId && status !== "running" && status !== "idle" && (
            <button onClick={() => navigate(`/results/${scanId}`)} className="btn-secondary ml-auto">
              View Results →
            </button>
          )}
        </div>
      </div>

      {status !== "idle" && (
        <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="glass-card p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-300">Scan Progress</h3>
            <span className="text-xs text-slate-400 capitalize">{status}</span>
          </div>
          <ProgressBar value={progress} />
          <LogConsole logs={logs} />
        </motion.div>
      )}
    </div>
  );
}
