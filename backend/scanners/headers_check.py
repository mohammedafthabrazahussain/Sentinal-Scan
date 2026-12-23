"""
Comprehensive Security Header Analyzer.

Performs a detailed inspection of HTTP response headers to identify missing,
malformed, weak, potentially unsafe, or strongly configured headers.
Supports scanning the HTTPS endpoint dynamically for HSTS.
"""
import re
import requests
from urllib.parse import urlparse
from .crawler import DEFAULT_HEADERS


def check(headers, target_url=None):
    findings = []
    
    # Normalize header keys to lowercase for case-insensitivity
    headers_lower = {k.lower(): v.strip() for k, v in headers.items()}
    
    # 1. Content-Security-Policy (CSP)
    csp_val = headers_lower.get("content-security-policy")
    if not csp_val:
        findings.append({
            "vulnerability": "Missing Security Header: Content-Security-Policy",
            "severity": "Medium",
            "affected_url": target_url,
            "description": "The Content-Security-Policy header is absent.",
            "impact": "Mitigates XSS and data-injection attacks by restricting sources scripts/styles can load from.",
            "exploitation": "Without a CSP, the page is susceptible to Cross-Site Scripting (XSS) if client-side input reflections or HTML injections are present.",
            "recommendation": "Configure the web server or application framework to return a strong 'Content-Security-Policy' header.",
            "owasp_ref": "A05:2021 - Security Misconfiguration",
            "evidence": "Header Content-Security-Policy was not returned in the HTTP response."
        })
    else:
        directives = [d.strip() for d in csp_val.split(";") if d.strip()]
        directive_map = {}
        for d in directives:
            parts = d.split(None, 1)
            if parts:
                name = parts[0].lower()
                val = parts[1] if len(parts) > 1 else ""
                directive_map[name] = val
        
        csp_weaknesses = []
        for dir_name in ["script-src", "style-src", "default-src"]:
            val = directive_map.get(dir_name, "")
            if "'unsafe-inline'" in val:
                csp_weaknesses.append(f"'{dir_name}' permits 'unsafe-inline', allowing inline code execution.")
        for dir_name in ["script-src", "default-src"]:
            val = directive_map.get(dir_name, "")
            if "'unsafe-eval'" in val:
                csp_weaknesses.append(f"'{dir_name}' permits 'unsafe-eval', allowing dynamic code evaluation.")
        for dir_name in ["script-src", "style-src", "connect-src", "img-src", "default-src"]:
            val = directive_map.get(dir_name, "")
            for item in val.split():
                if item in ("*", "http:", "https:", "data:"):
                    csp_weaknesses.append(f"'{dir_name}' allows overly broad source: '{item}'.")
        if "object-src" not in directive_map:
            csp_weaknesses.append("Missing 'object-src', leaving object/embed elements unrestricted.")
        if "base-uri" not in directive_map:
            csp_weaknesses.append("Missing 'base-uri', permitting modification of base URL tags (potential JS hijack).")
        frame_src = directive_map.get("frame-src", "")
        if frame_src and any(w in frame_src for w in ("*", "http:")):
            csp_weaknesses.append("Overly permissive 'frame-src' directive.")
            
        if csp_weaknesses:
            findings.append({
                "vulnerability": "Weak Content-Security-Policy (CSP) Configuration",
                "severity": "Low",
                "affected_url": target_url,
                "description": f"Content-Security-Policy header is present but contains weak directives:\n" + "\n".join([f"- {w}" for w in csp_weaknesses]),
                "impact": "A weak CSP reduces defense-in-depth strength, leaving potential bypass vectors for XSS.",
                "exploitation": "An attacker with XSS capability may bypass the policy checks if wildcard sources or inline scripts are permitted.",
                "recommendation": "Refine the CSP directive values to remove 'unsafe-inline' and 'unsafe-eval', restrict wildcards to explicit origins, and define 'object-src' and 'base-uri'.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": f"Content-Security-Policy: {csp_val}"
            })

    # 2. X-Frame-Options (XFO)
    xfo_val = headers_lower.get("x-frame-options")
    if not xfo_val:
        findings.append({
            "vulnerability": "Missing Security Header: X-Frame-Options",
            "severity": "Medium",
            "affected_url": target_url,
            "description": "The response does not include the 'X-Frame-Options' header.",
            "impact": "Absence of framing controls increases clickjacking risk unless covered by CSP frame-ancestors.",
            "exploitation": "An attacker embeds the target site in a transparent iframe on an external site, tricking users into clicking elements.",
            "recommendation": "Configure the server to return 'X-Frame-Options: SAMEORIGIN' or 'X-Frame-Options: DENY'.",
            "owasp_ref": "A05:2021 - Security Misconfiguration",
            "evidence": "Header X-Frame-Options was not returned in the HTTP response."
        })
    elif xfo_val.upper() not in ("DENY", "SAMEORIGIN"):
        findings.append({
            "vulnerability": "Weak / Non-Standard X-Frame-Options Header",
            "severity": "Low",
            "affected_url": target_url,
            "description": f"X-Frame-Options header has a weak or deprecated value: '{xfo_val}'.",
            "impact": "Browsers may ignore non-standard or unsupported XFO values, rendering clickjacking defenses ineffective.",
            "exploitation": "Deprecate options like ALLOW-FROM which are ignored by modern browsers.",
            "recommendation": "Set the X-Frame-Options header value to strictly 'DENY' or 'SAMEORIGIN'.",
            "owasp_ref": "A05:2021 - Security Misconfiguration",
            "evidence": f"X-Frame-Options: {xfo_val}"
        })

    # 3. X-Content-Type-Options
    xcto_val = headers_lower.get("x-content-type-options")
    if not xcto_val:
        findings.append({
            "vulnerability": "Missing Security Header: X-Content-Type-Options",
            "severity": "Low",
            "affected_url": target_url,
            "description": "The response does not include the 'X-Content-Type-Options' header.",
            "impact": "Allows browsers to perform MIME sniffing, potentially executing non-executable files.",
            "exploitation": "Attacker uploads a malicious script disguised as an image, and forces the browser to run it by exploiting MIME-sniffing.",
            "recommendation": "Configure the server to send 'X-Content-Type-Options: nosniff'.",
            "owasp_ref": "A05:2021 - Security Misconfiguration",
            "evidence": "Header X-Content-Type-Options was not returned in the HTTP response."
        })
    elif xcto_val.lower() != "nosniff":
        findings.append({
            "vulnerability": "Malformed X-Content-Type-Options Header",
            "severity": "Low",
            "affected_url": target_url,
            "description": f"X-Content-Type-Options header has an invalid value: '{xcto_val}'. Should be 'nosniff'.",
            "impact": "Non-compliant values fail to disable MIME-sniffing.",
            "exploitation": "Modern web browsers ignore non-compliant values and default to standard sniffing behaviors.",
            "recommendation": "Configure the server to return 'X-Content-Type-Options: nosniff'.",
            "owasp_ref": "A05:2021 - Security Misconfiguration",
            "evidence": f"X-Content-Type-Options: {xcto_val}"
        })

    # 4. Strict-Transport-Security (HSTS) - Evaluated strictly over HTTPS if available
    hsts_evaluated = False
    
    if target_url:
        host = urlparse(target_url).hostname
        if host:
            https_url = f"https://{host}:443"
            try:
                # Request HTTPS version to verify availability and inspect headers
                https_resp = requests.get(f"https://{host}/", headers=DEFAULT_HEADERS, timeout=3, allow_redirects=False)
                hsts_val = https_resp.headers.get("Strict-Transport-Security")
                hsts_evaluated = True
                
                if not hsts_val:
                    findings.append({
                        "vulnerability": "Missing Security Header: Strict-Transport-Security",
                        "severity": "High",
                        "affected_url": https_url,
                        "description": "The response from the HTTPS endpoint does not include the 'Strict-Transport-Security' (HSTS) header.",
                        "impact": "Forces browsers to use HTTPS, preventing SSL-stripping / downgrade attacks.",
                        "exploitation": "Attacker performs SSL-stripping/MITM on subsequent user visits, forcing unencrypted HTTP connections.",
                        "recommendation": "Configure the web server to return a 'Strict-Transport-Security' header with a duration of at least 6 months (e.g., max-age=15768000; includeSubDomains).",
                        "owasp_ref": "A05:2021 - Security Misconfiguration",
                        "evidence": f"HTTPS GET to https://{host}/ returned HTTP {https_resp.status_code} but Strict-Transport-Security was absent."
                    })
                else:
                    max_age_match = re.search(r"max-age=(\d+)", hsts_val, re.IGNORECASE)
                    if max_age_match:
                        max_age = int(max_age_match.group(1))
                        if max_age < 15768000:
                            findings.append({
                                "vulnerability": "Weak HSTS max-age Setting",
                                "severity": "Low",
                                "affected_url": https_url,
                                "description": f"Strict-Transport-Security max-age is set to {max_age} seconds, which is less than the recommended minimum of 6 months.",
                                "impact": "Short cache lifetimes limit the duration of HSTS protection, allowing downgrade windows.",
                                "exploitation": "An attacker can intercept connection requests if they occur after the HSTS cache expires.",
                                "recommendation": "Increase the HSTS max-age attribute value to at least 15768000.",
                                "owasp_ref": "A05:2021 - Security Misconfiguration",
                                "evidence": f"Strict-Transport-Security: {hsts_val}"
                            })
                    else:
                        findings.append({
                            "vulnerability": "Malformed HSTS Header",
                            "severity": "Low",
                            "affected_url": https_url,
                            "description": f"Strict-Transport-Security header value '{hsts_val}' is missing a valid max-age directive.",
                            "impact": "Browsers reject malformed HSTS headers, leaving the site unprotected.",
                            "exploitation": "The browser ignores the header and connects over plaintext HTTP.",
                            "recommendation": "Fix the HSTS header format to ensure a valid 'max-age' parameter is sent.",
                            "owasp_ref": "A05:2021 - Security Misconfiguration",
                            "evidence": f"Strict-Transport-Security: {hsts_val}"
                        })
            except requests.RequestException:
                # HTTPS is not available; HSTS is not applicable
                hsts_evaluated = True

    # Fallback checking if target_url was not checked or HTTPS connection could not be queried
    if not hsts_evaluated:
        hsts_val = headers_lower.get("strict-transport-security")
        if not hsts_val:
            findings.append({
                "vulnerability": "Missing Security Header: Strict-Transport-Security",
                "severity": "High",
                "affected_url": target_url,
                "description": "The response does not include the 'Strict-Transport-Security' (HSTS) header.",
                "impact": "Forces browsers to use HTTPS, preventing SSL-stripping / downgrade attacks.",
                "exploitation": "Attacker performs SSL-stripping/MITM on subsequent user visits, forcing unencrypted HTTP connections.",
                "recommendation": "Configure the web server to return a 'Strict-Transport-Security' header with a duration of at least 6 months.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": "Strict-Transport-Security was absent."
            })

    # 5. Referrer-Policy
    ref_val = headers_lower.get("referrer-policy")
    if not ref_val:
        findings.append({
            "vulnerability": "Missing Security Header: Referrer-Policy",
            "severity": "Low",
            "affected_url": target_url,
            "description": "The response does not include the 'Referrer-Policy' header.",
            "impact": "Controls how much referrer information is leaked to other sites.",
            "exploitation": "Sensitive parameters or internal URL structures are transmitted to external sites in the Referer header.",
            "recommendation": "Configure the server to send a Referrer-Policy header like 'strict-origin-when-cross-origin' or 'no-referrer'.",
            "owasp_ref": "A05:2021 - Security Misconfiguration",
            "evidence": "Header Referrer-Policy was not returned in the HTTP response."
        })
    elif ref_val.lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        findings.append({
            "vulnerability": "Weak Referrer-Policy Configuration",
            "severity": "Low",
            "affected_url": target_url,
            "description": f"The Referrer-Policy header is configured with a weak/permissive value: '{ref_val}'.",
            "impact": "Permits full referrer path leakage across origins or over plaintext connections.",
            "exploitation": "Referrer URLs containing private tokens or session IDs may leak to third parties.",
            "recommendation": "Set Referrer-Policy to 'strict-origin-when-cross-origin' or 'no-referrer'.",
            "owasp_ref": "A05:2021 - Security Misconfiguration",
            "evidence": f"Referrer-Policy: {ref_val}"
        })

    # 6. Permissions-Policy
    perm_val = headers_lower.get("permissions-policy")
    if not perm_val:
        findings.append({
            "vulnerability": "Missing Security Header: Permissions-Policy",
            "severity": "Low",
            "affected_url": target_url,
            "description": "The response does not include the 'Permissions-Policy' header.",
            "impact": "Restricts browser features/APIs (camera, geolocation, etc.) the page may use.",
            "exploitation": "Malicious frames or scripts on the page may request microphone, camera, or geographic sensor access without server restriction.",
            "recommendation": "Add a Permissions-Policy header containing a list of permitted browser APIs.",
            "owasp_ref": "A05:2021 - Security Misconfiguration",
            "evidence": "Header Permissions-Policy was not returned in the HTTP response."
        })

    # 7. Cross-Origin-Opener-Policy (COOP)
    coop_val = headers_lower.get("cross-origin-opener-policy")
    if not coop_val:
        findings.append({
            "vulnerability": "Missing Security Header: Cross-Origin-Opener-Policy",
            "severity": "Low",
            "affected_url": target_url,
            "description": "The response does not include the 'Cross-Origin-Opener-Policy' (COOP) header.",
            "impact": "COOP isolates documents from cross-origin popups, preventing access by other domains.",
            "exploitation": "Cross-origin window interactions can be abused to access window objects and side-channels.",
            "recommendation": "Configure the server to return 'Cross-Origin-Opener-Policy: same-origin'.",
            "owasp_ref": "A05:2021 - Security Misconfiguration",
            "evidence": "Header Cross-Origin-Opener-Policy was not returned in the HTTP response."
        })

    # 8. Cross-Origin-Resource-Policy (CORP)
    corp_val = headers_lower.get("cross-origin-resource-policy")
    if not corp_val:
        findings.append({
            "vulnerability": "Missing Security Header: Cross-Origin-Resource-Policy",
            "severity": "Low",
            "affected_url": target_url,
            "description": "The response does not include the 'Cross-Origin-Resource-Policy' (CORP) header.",
            "impact": "CORP prevents other origins from loading resources from the application to block cross-origin read attacks.",
            "exploitation": "External origins may embed and read raw site resources (images, scripts, data).",
            "recommendation": "Configure the server to return 'Cross-Origin-Resource-Policy: same-origin' or 'same-site'.",
            "owasp_ref": "A05:2021 - Security Misconfiguration",
            "evidence": "Header Cross-Origin-Resource-Policy was not returned in the HTTP response."
        })

    # 9. Cross-Origin-Embedder-Policy (COEP)
    coep_val = headers_lower.get("cross-origin-embedder-policy")
    if not coep_val:
        findings.append({
            "vulnerability": "Missing Security Header: Cross-Origin-Embedder-Policy",
            "severity": "Low",
            "affected_url": target_url,
            "description": "The response does not include the 'Cross-Origin-Embedder-Policy' (COEP) header.",
            "impact": "COEP prevents loading cross-origin resources that do not explicitly permit cross-origin usage.",
            "exploitation": "Allows cross-origin resources to be loaded, limiting capabilities to deploy cross-origin isolation.",
            "recommendation": "Configure the server to return 'Cross-Origin-Embedder-Policy: require-corp' or 'credentialless'.",
            "owasp_ref": "A05:2021 - Security Misconfiguration",
            "evidence": "Header Cross-Origin-Embedder-Policy was not returned in the HTTP response."
        })

    return findings
