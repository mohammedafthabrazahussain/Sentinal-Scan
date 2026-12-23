from flask import Blueprint, request, jsonify
from urllib.parse import urlparse
from database.db import db_cursor, loads
from utils import scan_service

scan_bp = Blueprint("scan", __name__)


@scan_bp.route("/api/scans", methods=["POST"])
def create_scan():
    data = request.get_json(silent=True) or {}
    target_url = (data.get("url") or "").strip()

    if not target_url:
        return jsonify({"error": "A target URL is required."}), 400

    parsed = urlparse(target_url if "://" in target_url else f"https://{target_url}")
    if not parsed.hostname:
        return jsonify({"error": "The URL provided is not valid."}), 400

    scan_id = scan_service.start_scan(target_url)
    return jsonify({"scan_id": scan_id, "status": "running"}), 201


@scan_bp.route("/api/scans/<int:scan_id>/stop", methods=["POST"])
def stop_scan(scan_id):
    scan_service.stop_scan(scan_id)
    return jsonify({"status": "stopping"})


@scan_bp.route("/api/scans/<int:scan_id>", methods=["GET"])
def get_scan(scan_id):
    scan = scan_service.get_status(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found."}), 404

    with db_cursor() as cur:
        cur.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,))
        findings = [dict(r) for r in cur.fetchall()]

    scan["summary"] = loads(scan.get("summary"), {})
    scan["findings"] = findings
    return jsonify(scan)


@scan_bp.route("/api/scans/<int:scan_id>", methods=["DELETE"])
def delete_scan(scan_id):
    with db_cursor(commit=True) as cur:
        cur.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
        cur.execute("DELETE FROM reports WHERE scan_id = ?", (scan_id,))
        cur.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    return jsonify({"status": "deleted"})


@scan_bp.route("/api/scans", methods=["GET"])
def list_scans():
    search = request.args.get("q", "").strip()
    with db_cursor() as cur:
        if search:
            cur.execute(
                "SELECT * FROM scans WHERE target_url LIKE ? ORDER BY id DESC",
                (f"%{search}%",),
            )
        else:
            cur.execute("SELECT * FROM scans ORDER BY id DESC")
        rows = [dict(r) for r in cur.fetchall()]
    return jsonify(rows)


@scan_bp.route("/api/dashboard/stats", methods=["GET"])
def dashboard_stats():
    with db_cursor() as cur:
        cur.execute("SELECT COUNT(*) as c FROM scans")
        total_scans = cur.fetchone()["c"]

        cur.execute(
            "SELECT COALESCE(SUM(critical_count),0) c, COALESCE(SUM(high_count),0) h, "
            "COALESCE(SUM(medium_count),0) m, COALESCE(SUM(low_count),0) l, "
            "COALESCE(AVG(security_score),0) avg_score FROM scans WHERE status='completed'"
        )
        agg = cur.fetchone()

        cur.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 5")
        recent = [dict(r) for r in cur.fetchall()]

    return jsonify({
        "total_scans": total_scans,
        "critical": agg["c"],
        "high": agg["h"],
        "medium": agg["m"],
        "low": agg["l"],
        "average_score": round(agg["avg_score"] or 0, 1),
        "recent_scans": recent,
    })
