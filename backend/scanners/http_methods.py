"""
HTTP method enumeration.

Sends an OPTIONS request (and confirms with a direct request) to see
which HTTP verbs the server advertises/accepts, and flags verbs that
are commonly dangerous if left enabled (PUT, DELETE, TRACE, CONNECT).
"""
import requests
from .crawler import DEFAULT_HEADERS

DANGEROUS_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT"}


def check(base_url, timeout=6):
    findings = []
    allowed = set()

    try:
        resp = requests.options(base_url, headers=DEFAULT_HEADERS, timeout=timeout)
        allow_header = resp.headers.get("Allow", "")
        allowed.update(m.strip().upper() for m in allow_header.split(",") if m.strip())
    except requests.RequestException:
        pass

    # Confirm TRACE specifically since it's the classic XST vector and not
    # every server reports it accurately via OPTIONS.
    try:
        resp = requests.request("TRACE", base_url, headers=DEFAULT_HEADERS, timeout=timeout)
        if resp.status_code < 400:
            allowed.add("TRACE")
    except requests.RequestException:
        pass

    risky_found = allowed & DANGEROUS_METHODS
    if risky_found:
        findings.append(
            {
                "vulnerability": "Dangerous HTTP Methods Enabled",
                "severity": "Medium",
                "affected_url": base_url,
                "description": f"The server accepts the following potentially dangerous method(s): {', '.join(sorted(risky_found))}.",
                "impact": "PUT/DELETE can allow unauthorized content modification; TRACE enables Cross-Site Tracing (XST) to steal cookies/headers.",
                "exploitation": "Attacker uses PUT/DELETE to upload/remove content if authorization checks are missing, or uses TRACE combined with XSS to read HttpOnly cookies.",
                "recommendation": "Disable unused HTTP methods at the web-server or framework level; only allow GET/POST/HEAD (plus PATCH if genuinely required, with proper authz).",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
            }
        )

    if allowed:
        findings.append(
            {
                "vulnerability": "HTTP Methods Info",
                "severity": "Info" if not risky_found else "Low",
                "affected_url": base_url,
                "description": f"Methods advertised/accepted by the server: {', '.join(sorted(allowed)) or 'none detected'}.",
                "impact": "Informational.",
                "exploitation": "N/A",
                "recommendation": "Review the list and disable anything not explicitly required.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
            }
        )

    return findings
