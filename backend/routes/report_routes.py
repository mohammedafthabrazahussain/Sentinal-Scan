import os
from flask import Blueprint, jsonify, send_file
from database.db import db_cursor
from reports.report_generator import generate_pdf_report
from scanners.risk_engine import score_findings

report_bp = Blueprint("report", __name__)


@report_bp.route("/api/scans/<int:scan_id>/report", methods=["POST"])
def create_report(scan_id):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
        scan = cur.fetchone()
        if not scan:
            return jsonify({"error": "Scan not found."}), 404
        cur.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,))
        findings = [dict(r) for r in cur.fetchall()]

    scan = dict(scan)
    risk = score_findings(findings) if findings else {
        "score": scan["security_score"] or 100, "grade": "A", "counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}, "total_issues": 0,
    }

    filepath = generate_pdf_report(scan, findings, risk)

    with db_cursor(commit=True) as cur:
        cur.execute("INSERT INTO reports (scan_id, file_path) VALUES (?, ?)", (scan_id, filepath))
        report_id = cur.lastrowid

    return jsonify({"report_id": report_id, "download_url": f"/api/reports/{report_id}/download"})


@report_bp.route("/api/reports", methods=["GET"])
def list_reports():
    with db_cursor() as cur:
        cur.execute(
            """
            SELECT r.id, r.scan_id, r.created_at, s.target_url, s.security_score
            FROM reports r JOIN scans s ON s.id = r.scan_id
            ORDER BY r.id DESC
            """
        )
        rows = [dict(r) for r in cur.fetchall()]
    return jsonify(rows)


@report_bp.route("/api/reports/<int:report_id>/download", methods=["GET"])
def download_report(report_id):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM reports WHERE id = ?", (report_id,))
        report = cur.fetchone()

    if not report or not os.path.exists(report["file_path"]):
        return jsonify({"error": "Report file not found."}), 404

    return send_file(report["file_path"], as_attachment=True, download_name=os.path.basename(report["file_path"]))


@report_bp.route("/api/reports/<int:report_id>", methods=["DELETE"])
def delete_report(report_id):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM reports WHERE id = ?", (report_id,))
        report = cur.fetchone()

    if report and os.path.exists(report["file_path"]):
        try:
            os.remove(report["file_path"])
        except OSError:
            pass

    with db_cursor(commit=True) as cur:
        cur.execute("DELETE FROM reports WHERE id = ?", (report_id,))

    return jsonify({"status": "deleted"})
