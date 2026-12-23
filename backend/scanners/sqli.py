"""
Structured SQL Injection Validator.

Compares Baseline vs Payload response properties (status code, content length,
and response duration) to identify anomalies, confirming SQL Injection
only when explicit database errors are matched.
"""
import time
import requests
from .crawler import DEFAULT_HEADERS

PAYLOADS = ["'", "' OR '1'='1", "admin'--", '" OR "1"="1']

SQL_ERROR_SIGNATURES = [
    "sql syntax", "mysql_fetch", "sqlstate", "ora-01756", "unclosed quotation mark",
    "quoted string not properly terminated", "sqlite3.operationalerror", "pg_query",
    "psql:", "warning: mysql", "microsoft odbc", "odbc sql server driver",
]


def scan_forms(forms, timeout=6):
    findings = []
    for form in forms:
        text_inputs = [i for i in form["inputs"] if i.get("name") and i.get("type") not in ("submit", "button", "hidden")]
        if not text_inputs:
            continue

        # 1. Establish Baseline Request
        baseline_data = {i["name"]: "test" for i in text_inputs}
        try:
            start_t = time.time()
            baseline_resp = _submit(form, baseline_data, timeout)
            baseline_time = time.time() - start_t
        except requests.RequestException:
            continue
        if baseline_resp is None:
            continue

        baseline_len = len(baseline_resp.text)
        baseline_status = baseline_resp.status_code

        # 2. Test Payloads
        for payload in PAYLOADS:
            payload_data = {i["name"]: payload for i in text_inputs}
            try:
                start_t = time.time()
                resp = _submit(form, payload_data, timeout)
                payload_time = time.time() - start_t
            except requests.RequestException:
                continue
            if resp is None:
                continue

            payload_len = len(resp.text)
            payload_status = resp.status_code
            body_lower = resp.text.lower()
            
            # Check for database error signatures
            hit_signature = next((sig for sig in SQL_ERROR_SIGNATURES if sig in body_lower), None)
            
            # Anomaly Checks
            length_delta = abs(payload_len - baseline_len)
            status_changed = payload_status != baseline_status
            
            evidence = (
                f"Form Action: {form['action']}\n"
                f"HTTP Method: {form['method'].upper()}\n"
                f"Parameter(s) tested: {[i['name'] for i in text_inputs]}\n"
                f"Payload tested: {payload}\n"
                f"Baseline response properties:\n"
                f"  - Status Code: {baseline_status}\n"
                f"  - Content Length: {baseline_len} characters\n"
                f"  - Response Time: {baseline_time:.3f} seconds\n"
                f"Payload response properties:\n"
                f"  - Status Code: {payload_status}\n"
                f"  - Content Length: {payload_len} characters\n"
                f"  - Response Time: {payload_time:.3f} seconds\n"
                f"Anomalies detected: "
                f"Status change ({status_changed}), Length delta ({length_delta} chars)\n"
                f"Database error signature: {hit_signature if hit_signature else 'None detected'}"
            )

            if hit_signature:
                findings.append({
                    "vulnerability": "Confirmed SQL Injection",
                    "severity": "Critical",
                    "affected_url": form["action"],
                    "description": f"Submitting SQL syntax probe ('{payload}') triggered database error: '{hit_signature}'.",
                    "impact": "Enables unauthorized reading, modifying, or deleting of database contents.",
                    "exploitation": "A database parser exception was returned, confirming query context escape.",
                    "recommendation": "Enforce parameterized queries or prepared statements across all database interactions.",
                    "owasp_ref": "A03:2021 - Injection",
                    "evidence": evidence
                })
                break
                
            elif (status_changed and payload_status >= 500) or (length_delta > 500 and length_delta > 0.2 * baseline_len):
                findings.append({
                    "vulnerability": "Potential SQL Injection",
                    "severity": "Medium",
                    "affected_url": form["action"],
                    "description": "Potential SQL injection; manual validation required.",
                    "impact": "Unsanitized parameters may influence sql execution queries if validated.",
                    "exploitation": "Behavior suggests input parameter anomalies, but database execution was unproven.",
                    "recommendation": "Review backend query construction and perform manual validation.",
                    "owasp_ref": "A03:2021 - Injection",
                    "evidence": evidence
                })
                break
                
    return findings


def _submit(form, data, timeout):
    if form["method"].upper() == "POST":
        return requests.post(form["action"], data=data, headers=DEFAULT_HEADERS, timeout=timeout)
    return requests.get(form["action"], params=data, headers=DEFAULT_HEADERS, timeout=timeout)
