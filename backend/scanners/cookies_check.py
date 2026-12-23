"""
Refactored Cookie Security Checker.

Inspects Set-Cookie headers for Secure, HttpOnly, and SameSite flags,
parsing each cookie attribute individually and generating context-aware
remediation for only the missing attributes.
"""
import re
import requests
from .crawler import DEFAULT_HEADERS

# Session cookie detection regex
SESSION_COOKIE_REGEX = re.compile(
    r".*(session|sid|token|auth|jwt|key|id|login|user|pwd|pass|cred|secret|s_id|xsrf|csrf).*",
    re.IGNORECASE
)


def check(base_url, timeout=6):
    findings = []
    try:
        resp = requests.get(base_url, headers=DEFAULT_HEADERS, timeout=timeout)
    except requests.RequestException:
        return findings

    raw_cookies = []
    if hasattr(resp.raw.headers, "get_all"):
        raw_cookies = resp.raw.headers.get_all("Set-Cookie")
    
    if not raw_cookies:
        single = resp.headers.get("Set-Cookie")
        raw_cookies = [single] if single else []

    for cookie_str in raw_cookies:
        parts = [p.strip() for p in cookie_str.split(";") if p.strip()]
        if not parts:
            continue
            
        cookie_kv = parts[0]
        if "=" not in cookie_kv:
            continue
            
        name, _ = cookie_kv.split("=", 1)
        name = name.strip()
        
        # Track attributes
        has_secure = False
        has_httponly = False
        has_samesite = False
        samesite_value = "MISSING"
        path_value = "NOT SET"
        domain_value = "NOT SET"
        
        for part in parts[1:]:
            part_lower = part.lower()
            if part_lower == "secure":
                has_secure = True
            elif part_lower == "httponly":
                has_httponly = True
            elif part_lower.startswith("samesite"):
                has_samesite = True
                if "=" in part:
                    samesite_value = part.split("=", 1)[1].strip()
                else:
                    samesite_value = "PRESENT"
            elif part_lower.startswith("path"):
                if "=" in part:
                    path_value = part.split("=", 1)[1].strip()
            elif part_lower.startswith("domain"):
                if "=" in part:
                    domain_value = part.split("=", 1)[1].strip()

        missing = []
        remediations = []
        
        if not has_secure:
            missing.append("Secure")
            remediations.append(f"Add the 'Secure' attribute to the '{name}' cookie.")
        if not has_httponly:
            missing.append("HttpOnly")
            remediations.append(f"Add the 'HttpOnly' attribute to the '{name}' cookie.")
        if not has_samesite:
            missing.append("SameSite")
            remediations.append(f"Configure an appropriate 'SameSite' attribute value (e.g., SameSite=Lax) for the '{name}' cookie.")

        if missing:
            is_session = bool(SESSION_COOKIE_REGEX.match(name))
            
            # Severity mapping
            if is_session:
                severity = "High" if "HttpOnly" in missing else "Medium"
                purpose = "Session/Authentication cookie"
            else:
                severity = "Low"
                purpose = "Preference/Configuration cookie"
                
            evidence = (
                f"Cookie: {name}\n"
                f"Purpose: {purpose}\n"
                f"Secure: {'PRESENT' if has_secure else 'MISSING'}\n"
                f"HttpOnly: {'PRESENT' if has_httponly else 'MISSING'}\n"
                f"SameSite: {samesite_value}\n"
                f"Path: {path_value}\n"
                f"Domain: {domain_value}"
            )
            
            findings.append({
                "vulnerability": f"Insecure Cookie: {name}",
                "severity": severity,
                "affected_url": base_url,
                "description": f"Cookie '{name}' ({purpose}) is missing the following security attribute(s): {', '.join(missing)}.",
                "impact": f"Cookies without secure attributes may be leaked over plaintext channels (missing Secure), read by malicious client-side scripts (missing HttpOnly), or vulnerable to cross-site request forgery (missing SameSite).",
                "exploitation": f"An attacker with network sniffing or script injection capabilities may capture the '{name}' cookie to hijack the user session.",
                "recommendation": " ".join(remediations),
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": evidence
            })
            
    return findings
