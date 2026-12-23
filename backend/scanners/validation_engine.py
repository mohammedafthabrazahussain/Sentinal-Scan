"""
Refactored Centralized Validation and Post-Processing Engine.

Processes raw findings through the context analysis and validation pipeline:
Detection -> Evidence Collection -> Response Classification -> Context Analysis ->
Validation -> Confidence -> Classification -> Severity -> Deduplication / Aggregation ->
Reference Mapping -> Score Calculation -> Dynamic Report Generation
"""
import re
from urllib.parse import urlparse

# Controlled Taxonomy System
TAXONOMY = {
    "xss": ("Web Application", "Input Validation", "XSS"),
    "sqli": ("Web Application", "Injection", "SQL Injection"),
    "cookies": ("Web Application", "Session Management", "Cookie Security"),
    "csp": ("Web Security", "Security Headers", "CSP"),
    "clickjacking": ("Web Security", "Security Headers", "Framing Protection"),
    "xcto": ("Web Security", "Security Headers", "MIME Sniffing Protection"),
    "referrer": ("Web Security", "Security Headers", "Referrer Policy"),
    "permissions": ("Web Security", "Security Headers", "Permissions Policy"),
    "coop": ("Web Security", "Security Headers", "Cross-Origin Opener Policy"),
    "coep": ("Web Security", "Security Headers", "Cross-Origin Embedder Policy"),
    "corp": ("Web Security", "Security Headers", "Cross-Origin Resource Policy"),
    "tls": ("Transport Security", "TLS/Certificate", "TLS/Certificate"),
    "hsts": ("Transport Security", "HTTP Strict Transport Security", "HTTP Strict Transport Security"),
    "tech_disclosure": ("Information Disclosure", "Technology Fingerprinting", "Technology Fingerprinting"),
    "port_exposure": ("Network Security", "Service Exposure", "Service Exposure"),
    "sensitive_exposure": ("Information Disclosure", "Sensitive Resource Exposure", "Sensitive Resource Exposure"),
    "cors": ("Web Security", "Cross-Origin Security", "Cross-Origin Security"),
    "http_methods": ("Web Application", "HTTP Methods", "HTTP Methods"),
    "open_redirect": ("Web Application", "Input Validation", "Open Redirect"),
    "general": ("General Security", "General configuration", "General configuration")
}

# Central Reference Registry
REFERENCES_REGISTRY = {
    "csp": {
        "links": "OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/\nMDN Content-Security-Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy",
        "category_key": "csp"
    },
    "xfo": {
        "links": "OWASP Clickjacking Defense Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html\nMDN X-Frame-Options: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
        "category_key": "clickjacking"
    },
    "xcto": {
        "links": "OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/\nMDN X-Content-Type-Options: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
        "category_key": "xcto"
    },
    "referrer": {
        "links": "OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/\nMDN Referrer-Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
        "category_key": "referrer"
    },
    "permissions": {
        "links": "OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/\nMDN Permissions-Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
        "category_key": "permissions"
    },
    "coop": {
        "links": "MDN Cross-Origin-Opener-Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy",
        "category_key": "coop"
    },
    "corp": {
        "links": "MDN Cross-Origin-Resource-Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy",
        "category_key": "corp"
    },
    "coep": {
        "links": "MDN Cross-Origin-Embedder-Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Embedder-Policy",
        "category_key": "coep"
    },
    "cors": {
        "links": "OWASP Web Security Testing Guide (WSTG-CONF-07 - Testing CORS): https://owasp.org/www-project-web-security-testing-guide/\nMDN CORS Guide: https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
        "category_key": "cors"
    },
    "xss": {
        "links": "OWASP XSS Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html\nOWASP Web Security Testing Guide (WSTG-INPV-01 - Testing Reflected XSS): https://owasp.org/www-project-web-security-testing-guide/",
        "category_key": "xss"
    },
    "sqli": {
        "links": "OWASP SQL Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html\nOWASP Web Security Testing Guide (WSTG-INPV-05 - Testing SQL Injection): https://owasp.org/www-project-web-security-testing-guide/",
        "category_key": "sqli"
    },
    "cookies": {
        "links": "OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html\nOWASP Secure Cookie Attribute Guidance",
        "category_key": "cookies"
    },
    "tls": {
        "links": "OWASP Transport Layer Protection Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html\nMozilla SSL Configuration Generator: https://ssl-config.mozilla.org/",
        "category_key": "tls"
    },
    "hsts": {
        "links": "OWASP Transport Layer Protection: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html\nMDN Strict-Transport-Security: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
        "category_key": "hsts"
    },
    "tech_disclosure": {
        "links": "OWASP Information Disclosure Guidance: https://cheatsheetseries.owasp.org/cheatsheets/Information_Disclosure_Cheat_Sheet.html",
        "category_key": "tech_disclosure"
    },
    "sensitive_exposure": {
        "links": "OWASP Web Security Testing Guide (WSTG-INFO-05 - Content Spoofing / Exposed Files): https://owasp.org/www-project-web-security-testing-guide/",
        "category_key": "sensitive_exposure"
    },
    "port_exposure": {
        "links": "OWASP Network Security / Service Exposure Guidance",
        "category_key": "port_exposure"
    },
    "http_methods": {
        "links": "OWASP Web Security Testing Guide (WSTG-CONF-06 - Test HTTP Methods): https://owasp.org/www-project-web-security-testing-guide/",
        "category_key": "http_methods"
    },
    "open_redirect": {
        "links": "OWASP Unvalidated Redirects and Forwards Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
        "category_key": "open_redirect"
    }
}


def validate_findings(raw_findings, target_url):
    parsed_target = urlparse(target_url)
    is_https = parsed_target.scheme == "https"
    
    # 1. Parse global context elements
    csp_has_frame_ancestors = False
    for f in raw_findings:
        title = f.get("vulnerability", "")
        desc = f.get("description", "")
        if "Content-Security-Policy" in title and "missing" not in title.lower():
            if "frame-ancestors" in desc.lower():
                csp_has_frame_ancestors = True

    # 2. Process findings
    enriched = []
    
    for f in raw_findings:
        title = f.get("vulnerability", "")
        severity = f.get("severity", "Info")
        affected = f.get("affected_url") or target_url
        desc = f.get("description", "")
        impact = f.get("impact", "")
        rec = f.get("recommendation", "")
        evidence = f.get("evidence", "")
        
        # Taxonomy mapping
        cat_key = _detect_category_key(title, desc)
        main_cat, sub_cat, display_cat = TAXONOMY.get(cat_key, TAXONOMY["general"])
        
        validation_status = "CONFIRMED"
        confidence = "High"
        ref_reg_key = cat_key
        
        # --- Clean descriptions and recommendations of aggressive wording ---
        desc = _clean_tone(desc)
        impact = _clean_tone(impact)
        rec = _clean_tone(rec)
        
        # --- Category specific rules ---
        if cat_key == "csp":
            validation_status = "HARDENING"
            if "missing" in title.lower() or "absent" in title.lower():
                has_xss = any("XSS" in rf.get("vulnerability", "") for rf in raw_findings)
                severity = "Medium" if has_xss else "Low"
            else:
                severity = "Low"
                
        elif cat_key == "clickjacking":
            ref_reg_key = "xfo"
            if csp_has_frame_ancestors:
                title = "X-Frame-Options Omitted (Protected by CSP)"
                validation_status = "EXPECTED"
                severity = "Info"
                desc = "The X-Frame-Options header is missing, but framing protection is enforced via CSP frame-ancestors."
                rec = "No action required. Maintaining a strong CSP frame-ancestors is the modern standard for clickjacking protection."
            else:
                title = "Clickjacking protection not explicitly configured"
                validation_status = "HARDENING"
                severity = "Low"
                desc = "The page does not explicitly enforce clickjacking protection using X-Frame-Options or CSP frame-ancestors."
                rec = "Configure the server to return 'X-Frame-Options: SAMEORIGIN' or implement a CSP with a 'frame-ancestors' directive."

        elif cat_key == "xcto":
            validation_status = "HARDENING"
            severity = "Low"
            desc = "The response does not include the 'X-Content-Type-Options' header."
            impact = "The absence of X-Content-Type-Options: nosniff weakens browser MIME-type enforcement. Risk is context-dependent, particularly for resources containing user-controlled content."
            rec = "Configure the server to return 'X-Content-Type-Options: nosniff'."

        elif cat_key == "referrer":
            validation_status = "HARDENING"
            severity = "Low"
            impact = "A Referrer-Policy header is not explicitly configured. This reduces control over referrer information sent to other origins. Actual exposure depends on URL structure, browser behavior, and application flows."
            rec = "Configure a Referrer-Policy header like 'strict-origin-when-cross-origin' to prevent unintended URL exposure."

        elif cat_key == "permissions":
            validation_status = "HARDENING"
            severity = "Info"
            
        elif cat_key in ("coop", "coep", "corp"):
            validation_status = "INFO"
            severity = "Info"
            impact = "Cross-Origin policies (COOP, COEP, CORP) help isolate the web application from cross-origin resource leaks. Consider enabling these controls if the application requires cross-origin isolation or related protections."
            rec = "Review compatibility and consider enabling appropriate Cross-Origin isolation headers."

        elif cat_key == "hsts":
            # HSTS is evaluated on the HTTPS endpoint
            if not affected.startswith("https://"):
                validation_status = "INFO"
                severity = "Info"
                title = "HSTS Check Omitted (HTTPS not evaluated)"
                desc = "HSTS check is omitted because HTTPS endpoint was not reachable for validation."
                rec = "Ensure HTTPS is enabled on port 443 and configure the Strict-Transport-Security header."
            else:
                validation_status = "HARDENING"
                severity = "Medium" if "missing" in title.lower() else "Low"

        elif cat_key == "tech_disclosure":
            # Server version/banner disclosure details
            if "version" in title.lower() or "/" in desc:
                validation_status = "HARDENING"
                severity = "Low"
            else:
                validation_status = "INFO"
                severity = "Info"
            rec = _get_tech_remediation(desc)

        elif cat_key == "port_exposure":
            # open port cases
            port_match = re.search(r"(\d+)", title)
            port_num = int(port_match.group(1)) if port_match else 0
            
            if port_num == 443:
                title = "Expected Port Open: 443 (HTTPS)"
                validation_status = "EXPECTED"
                severity = "Info"
            elif port_num == 80:
                if "no https redirect" in title.lower():
                    validation_status = "HARDENING"
                    severity = "Medium"
                else:
                    title = "Port 80 Redirects to HTTPS (Expected)"
                    validation_status = "EXPECTED"
                    severity = "Info"
            elif port_num == 8080:
                if "console" in title.lower() or "exposed" in title.lower():
                    validation_status = "CONFIRMED"
                    severity = "High"
                else:
                    title = "Open Port: 8080 (HTTP)"
                    validation_status = "INFO"
                    severity = "Info"
            else:
                validation_status = "INFO"
                severity = "Info"

        elif cat_key == "tls":
            if "expired" in title.lower() or "invalid" in title.lower() or "untrusted" in title.lower():
                validation_status = "CONFIRMED"
            elif "expiring" in title.lower() or "weak" in title.lower():
                validation_status = "HARDENING"
            else:
                validation_status = "EXPECTED"
                severity = "Info"

        elif cat_key == "xss":
            if "potential" in title.lower() or "manual" in title.lower():
                validation_status = "POTENTIAL"
                confidence = "Low"
                severity = "Medium"
            else:
                validation_status = "CONFIRMED"
                severity = "High"
                
        elif cat_key == "sqli":
            if "potential" in title.lower() or "possible" in title.lower():
                validation_status = "POTENTIAL"
                confidence = "Low"
                severity = "Medium"
            else:
                validation_status = "CONFIRMED"
                severity = "Critical"

        elif cat_key == "cookies":
            if "JSESSIONID" in title or "SESS" in title or "token" in title.lower():
                validation_status = "CONFIRMED"
            else:
                validation_status = "HARDENING"

        # Reference Verification Rule
        ref_text = ""
        ref_info = REFERENCES_REGISTRY.get(ref_reg_key)
        if ref_info:
            if ref_info["category_key"] == cat_key:
                ref_text = ref_info["links"]

        enriched.append({
            "vulnerability": title,
            "severity": severity,
            "affected_url": affected,
            "description": desc,
            "impact": impact,
            "exploitation": f.get("exploitation", ""),
            "recommendation": rec,
            "owasp_ref": f.get("owasp_ref", ""),
            "status": f.get("status", "open"),
            "finding_type": "PASS" if validation_status in ("EXPECTED", "NOT_VULNERABLE") else ("INFO" if validation_status == "INFO" else "VULNERABILITY"),
            "confidence": confidence,
            "category": f"{main_cat} → {sub_cat}",
            "evidence": evidence,
            "why_this_matters": impact,
            "validation_status": validation_status,
            "references_links": ref_text,
            "affected_endpoints": [affected]
        })

    # 3. DEDUPLICATION AND AGGREGATION
    aggregated_map = {}
    for ef in enriched:
        group_key = (
            ef["category"],
            ef["vulnerability"],
            ef["validation_status"],
            ef["finding_type"],
            ef["severity"]
        )
        if group_key not in aggregated_map:
            aggregated_map[group_key] = ef
        else:
            parent = aggregated_map[group_key]
            if ef["affected_url"] not in parent["affected_endpoints"]:
                parent["affected_endpoints"].append(ef["affected_url"])

    final_findings = []
    for group_key, parent in aggregated_map.items():
        endpoints = parent["affected_endpoints"]
        if len(endpoints) > 1:
            parent["affected_url"] = target_url
            orig_evidence = parent["evidence"]
            endpoints_list = "\n".join([f"- {url}" for url in sorted(endpoints)])
            parent["evidence"] = (
                f"Aggregated Occurrences ({len(endpoints)} endpoints):\n"
                f"{endpoints_list}\n\n"
                f"Observation Details:\n{orig_evidence}"
            )
        final_findings.append(parent)

    return final_findings


def _detect_category_key(title, desc):
    t = title.lower() + " " + desc.lower()
    if "content-security-policy" in t or "csp" in t:
        return "csp"
    elif "x-frame-options" in t or "clickjacking" in t:
        return "clickjacking"
    elif "x-content-type-options" in t:
        return "xcto"
    elif "referrer-policy" in t:
        return "referrer"
    elif "permissions-policy" in t:
        return "permissions"
    elif "cross-origin-opener-policy" in t:
        return "coop"
    elif "cross-origin-embedder-policy" in t:
        return "coep"
    elif "cross-origin-resource-policy" in t:
        return "corp"
    elif "strict-transport-security" in t or "hsts" in t:
        return "hsts"
    elif "ssl" in t or "tls" in t or "certificate" in t:
        return "tls"
    elif "cookie" in t:
        return "cookies"
    elif "sql injection" in t or "sqli" in t:
        return "sqli"
    elif "xss" in t or "cross-site scripting" in t:
        return "xss"
    elif "port" in t or "open port" in t:
        return "port_exposure"
    elif "server banner" in t or "technology version" in t or "framework disclosure" in t or "technology fingerprinting" in t or "server:" in t or "x-powered-by" in t:
        return "tech_disclosure"
    elif "sensitive resource" in t or "exposed resource" in t or "directory listing" in t:
        return "sensitive_exposure"
    elif "cors" in t:
        return "cors"
    elif "method" in t:
        return "http_methods"
    elif "redirect" in t:
        return "open_redirect"
    return "general"


def _get_tech_remediation(desc):
    desc_lower = desc.lower()
    if "coyote" in desc_lower or "tomcat" in desc_lower:
        return (
            "For Apache Coyote/Tomcat:\n"
            "- Suppress version banners by setting server=\"Custom Server Name\" on the <Connector> element in Tomcat's server.xml file.\n"
            "- Alternatively, rewrite the Server response header at the reverse proxy (e.g. Apache, Nginx, or F5) routing traffic to Tomcat."
        )
    elif "nginx" in desc_lower:
        return (
            "For Nginx:\n"
            "- Set 'server_tokens off;' in the nginx.conf configuration file to hide version information."
        )
    elif "apache" in desc_lower:
        return (
            "For Apache HTTP Server:\n"
            "- Set 'ServerTokens ProductOnly' and 'ServerSignature Off' in the httpd.conf configuration file."
        )
    elif "vercel" in desc_lower:
        return (
            "For Vercel:\n"
            "- Server headers are injected at the Vercel Edge layer. Suppressing this header is not supported by Vercel; it presents minimal exposure risk."
        )
    else:
        return "Configure your web server or hosting platform to suppress detailed version banners in HTTP response headers."


def _clean_tone(text):
    if not text:
        return ""
    text = text.replace("Attacker can exploit this", "This configuration may increase exposure")
    text = text.replace("An attacker can", "An attacker may attempt to")
    text = text.replace("An attacker will", "A third party could")
    text = text.replace("vulnerability exists", "security hardening weakness was observed")
    text = text.replace("allows unauthorized access", "may potentially permit unauthorized access under specific conditions")
    text = text.replace("can lead to", "may increase exposure to")
    return text
