"""
Orchestrates a full scan: crawl -> run each vulnerability module -> score
-> persist to SQLite. Runs in a background thread per scan so the API
can return immediately and the frontend can poll for progress/logs.
"""
import time
import threading
import requests
from urllib.parse import urlparse

from database.db import db_cursor, dumps, loads
from scanners.crawler import Crawler, DEFAULT_HEADERS
from scanners import sqli, xss, open_redirect, headers_check, cookies_check, directory_enum, port_scan, ssl_check, http_methods, validation_engine
from scanners.risk_engine import score_findings

# in-memory registry so the frontend can poll live status without re-querying
# the whole logs blob from SQLite every second
ACTIVE_SCANS = {}


def normalize_url(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url.rstrip("/")


def start_scan(target_url):
    target_url = normalize_url(target_url)

    with db_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO scans (target_url, status, logs) VALUES (?, 'running', '[]')",
            (target_url,),
        )
        scan_id = cur.lastrowid

    ACTIVE_SCANS[scan_id] = {"status": "running", "logs": [], "stop": False}

    thread = threading.Thread(target=_run_scan, args=(scan_id, target_url), daemon=True)
    thread.start()
    return scan_id


def stop_scan(scan_id):
    if scan_id in ACTIVE_SCANS:
        ACTIVE_SCANS[scan_id]["stop"] = True


def get_status(scan_id):
    live = ACTIVE_SCANS.get(scan_id)
    with db_cursor() as cur:
        cur.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
        row = cur.fetchone()
    if not row:
        return None
    result = dict(row)
    result["logs"] = live["logs"] if live else loads(result.get("logs"), [])
    return result


def _run_scan(scan_id, target_url):
    logs = ACTIVE_SCANS[scan_id]["logs"]

    def log(msg):
        entry = f"[{time.strftime('%H:%M:%S')}] {msg}"
        logs.append(entry)

    start_time = time.time()
    findings = []

    try:
        log(f"Starting scan of {target_url}")

        if ACTIVE_SCANS[scan_id]["stop"]:
            return _finalize(scan_id, target_url, [], start_time, 0, "stopped", logs)

        # 1. Reachability check
        try:
            base_resp = requests.get(target_url, headers=DEFAULT_HEADERS, timeout=8)
            log(f"Target reachable ({base_resp.status_code})")
        except requests.RequestException as exc:
            log(f"ERROR: target unreachable ({exc})")
            return _finalize(scan_id, target_url, [], start_time, 0, "failed", logs)

        # 2. Crawl
        log("Crawling site (pages, forms, scripts, links)...")
        crawler = Crawler(target_url, max_pages=12, log=log)
        pages = crawler.crawl()
        log(f"Crawl complete: {len(pages)} page(s) discovered")

        all_forms = [f for p in pages for f in p["forms"]]
        log(f"Found {len(all_forms)} form(s) across crawled pages")

        if ACTIVE_SCANS[scan_id]["stop"]:
            return _finalize(scan_id, target_url, findings, start_time, len(pages), "stopped", logs)

        # 3. SQL Injection
        log("Testing forms for SQL Injection...")
        findings += sqli.scan_forms(all_forms)

        # 4. XSS
        log("Testing forms for reflected XSS...")
        findings += xss.scan_forms(all_forms)

        # 5. Open redirect
        log("Checking for open redirect parameters...")
        findings += open_redirect.scan_pages(pages)

        # 6. Security headers (use homepage response headers)
        log("Checking security headers...")
        findings += headers_check.check(pages[0]["headers"] if pages else base_resp.headers, target_url)

        # 7. Cookies
        log("Checking cookie security flags...")
        findings += cookies_check.check(target_url)

        # 8. Directory enumeration
        log("Enumerating common sensitive paths...")
        findings += directory_enum.scan(target_url)

        if ACTIVE_SCANS[scan_id]["stop"]:
            return _finalize(scan_id, target_url, findings, start_time, len(pages), "stopped", logs)

        # 9. Port scan
        log("Scanning common ports...")
        port_findings, open_ports = port_scan.scan(target_url)
        findings += port_findings
        log(f"Open ports: {open_ports if open_ports else 'none detected'}")

        # 10. SSL/TLS
        log("Checking SSL/TLS certificate and configuration...")
        findings += ssl_check.check(target_url)

        # 11. HTTP methods
        log("Enumerating HTTP methods...")
        findings += http_methods.check(target_url)

        log(f"Scan complete: {len(findings)} raw finding(s)")
        log("Running findings validation and classification layer...")
        findings = validation_engine.validate_findings(findings, target_url)
        log(f"Validation complete: {len(findings)} finding(s) finalized")
        return _finalize(scan_id, target_url, findings, start_time, len(pages), "completed", logs)

    except Exception as exc:  # noqa: BLE001 - want to persist any unexpected failure
        log(f"ERROR: unexpected failure - {exc}")
        # Run validation engine even on failures to ensure schema consistency
        try:
            findings = validation_engine.validate_findings(findings, target_url)
        except Exception:
            pass
        return _finalize(scan_id, target_url, findings, start_time, 0, "failed", logs)


def _finalize(scan_id, target_url, findings, start_time, pages_crawled, status, logs):
    duration = time.time() - start_time
    risk = score_findings(findings)

    with db_cursor(commit=True) as cur:
        cur.execute(
            """
            UPDATE scans SET status=?, finished_at=datetime('now'), duration_seconds=?,
                pages_crawled=?, security_score=?, critical_count=?, high_count=?,
                medium_count=?, low_count=?, info_count=?, logs=?, summary=?
            WHERE id=?
            """,
            (
                status, duration, pages_crawled, risk["score"],
                risk["counts"]["Critical"], risk["counts"]["High"], risk["counts"]["Medium"],
                risk["counts"]["Low"], risk["counts"]["Info"], dumps(logs),
                dumps({"grade": risk["grade"], "total_issues": risk["total_issues"]}),
                scan_id,
            ),
        )
        for f in findings:
            cur.execute(
                """
                INSERT INTO findings (scan_id, vulnerability, severity, affected_url, description,
                    impact, exploitation, recommendation, owasp_ref, status,
                    finding_type, confidence, category, evidence, why_this_matters,
                    validation_status, references_links)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id, f["vulnerability"], f["severity"], f.get("affected_url"),
                    f.get("description"), f.get("impact"), f.get("exploitation"),
                    f.get("recommendation"), f.get("owasp_ref"),
                    f.get("finding_type", "VULNERABILITY"), f.get("confidence", "High"),
                    f.get("category"), f.get("evidence"), f.get("why_this_matters"),
                    f.get("validation_status"), f.get("references_links")
                ),
            )

    if scan_id in ACTIVE_SCANS:
        ACTIVE_SCANS[scan_id]["status"] = status
    return status
