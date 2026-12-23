"""
Open redirect detector.

Looks for common redirect-style query parameters on crawled pages and
tests whether supplying an external URL causes the server to redirect
there. Uses a harmless external destination (example.com) purely as a
canary -- no attacker infrastructure involved.
"""
import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from .crawler import DEFAULT_HEADERS

REDIRECT_PARAM_NAMES = {"redirect", "url", "next", "return", "returnurl", "return_url", "dest", "destination", "continue", "target"}
CANARY = "https://example.com/"


def scan_pages(pages, timeout=6):
    findings = []
    tested_urls = set()

    for page in pages:
        parsed = urlparse(page["url"])
        qs = parse_qs(parsed.query)
        matching_params = [p for p in qs if p.lower() in REDIRECT_PARAM_NAMES]
        if not matching_params or page["url"] in tested_urls:
            continue
        tested_urls.add(page["url"])

        for param in matching_params:
            new_qs = qs.copy()
            new_qs[param] = [CANARY]
            test_url = urlunparse(parsed._replace(query=urlencode(new_qs, doseq=True)))
            try:
                resp = requests.get(test_url, headers=DEFAULT_HEADERS, timeout=timeout, allow_redirects=False)
            except requests.RequestException:
                continue

            location = resp.headers.get("Location", "")
            if resp.status_code in (301, 302, 303, 307, 308) and CANARY.rstrip("/") in location:
                findings.append(
                    {
                        "vulnerability": "Open Redirect",
                        "severity": "Medium",
                        "affected_url": page["url"],
                        "description": f"The parameter '{param}' accepts an arbitrary external URL and the server issues a redirect to it without validation.",
                        "impact": "Attackers can craft links that appear to point to the trusted domain but redirect victims to phishing or malware sites.",
                        "exploitation": "Attacker sends a victim a link like target.com/login?redirect=https://evil.example, which the victim trusts because the initial domain is legitimate.",
                        "recommendation": "Validate redirect targets against an allow-list of internal paths, or require a signed/mapped token instead of a raw URL.",
                        "owasp_ref": "A01:2021 - Broken Access Control",
                    }
                )
    return findings
