"""
Exposed Resource, Directory Listing, Information Disclosure and CORS Analyzer.

Probes paths on the target to identify sensitive files, directory listings,
and framework disclosures. Employs Single Page Application (SPA) routing fallback
checks to eliminate false positives.
"""
import uuid
import re
import requests
from urllib.parse import urlparse
from .crawler import DEFAULT_HEADERS

COMMON_PATHS = [
    "/admin", "/login", "/uploads", "/private", "/config", "/backup",
    "/.git", "/.env", "/config.php", "/web.config", "/settings.py",
    "/robots.txt", "/sitemap.xml", "/main.js.map"
]


def scan(base_url, timeout=5):
    findings = []
    host = urlparse(base_url).hostname
    if not host:
        return findings

    # 1. Probe for SPA Fallback behavior
    # Some platforms (like Vercel, Netlify, or custom React Router setups)
    # redirect all non-existent paths back to the index page with a 200 OK status.
    spa_fallback_detected = False
    fallback_html = ""
    fallback_len = 0
    
    random_path = f"/nonexistent_path_{uuid.uuid4().hex[:8]}"
    random_url = base_url.rstrip("/") + random_path
    
    try:
        resp_fallback = requests.get(random_url, headers=DEFAULT_HEADERS, timeout=timeout, allow_redirects=False)
        if resp_fallback.status_code == 200:
            spa_fallback_detected = True
            fallback_html = resp_fallback.text
            fallback_len = len(resp_fallback.text)
    except requests.RequestException:
        pass

    # 2. CORS configuration check
    _test_cors(base_url, findings, timeout)

    # 3. Path enumeration
    for path in COMMON_PATHS:
        url = base_url.rstrip("/") + path
        try:
            resp = requests.get(url, headers=DEFAULT_HEADERS, timeout=timeout, allow_redirects=False)
        except requests.RequestException:
            continue

        status = resp.status_code
        content_type = resp.headers.get("Content-Type", "")
        content_len = len(resp.text)
        
        # Determine Response Classification
        classification = "unknown"
        if status == 404:
            classification = "404 not found"
        elif status == 403:
            classification = "403 forbidden"
        elif status == 401:
            classification = "401 authentication required"
        elif status == 405:
            classification = "405 method not allowed"
        elif status == 301:
            classification = "301 redirect"
        elif status in (302, 303, 307, 308):
            classification = "302 redirect"
        elif status >= 500:
            classification = "500 server error"
        elif status == 200:
            if "application/json" in content_type.lower():
                classification = "API response"
            # Check if this matches SPA fallback
            elif spa_fallback_detected and (resp.text == fallback_html or abs(content_len - fallback_len) < 100):
                classification = "200 SPA fallback"
            else:
                # Analyze content for actual exposure signatures
                body_lower = resp.text.lower()
                
                # Check for standard directories/files
                if path in ("/robots.txt", "/sitemap.xml"):
                    classification = "static resource"
                elif "index of /" in body_lower or "directory listing" in body_lower or "parent directory" in body_lower:
                    classification = "directory listing"
                else:
                    # File-specific signatures
                    has_sensitive_signatures = False
                    
                    if path == "/.env":
                        # Check for environment variables pattern: KEY=VALUE
                        if re.search(r"^[A-Za-z0-9_]+=[^\n]+", resp.text, re.MULTILINE) or "db_host" in body_lower or "secret" in body_lower or "password" in body_lower:
                            has_sensitive_signatures = True
                            
                    elif path == "/.git":
                        # Git index/refs signatures
                        if "ref:" in body_lower or "repository" in body_lower or "git" in body_lower:
                            has_sensitive_signatures = True
                            
                    elif path == "/main.js.map":
                        # Source map must contain JSON structure with sources/version
                        if '"version":' in body_lower and '"sources":' in body_lower:
                            has_sensitive_signatures = True
                            
                    elif path in ("/config", "/backup", "/config.php", "/web.config", "/settings.py"):
                        # PHP configurations, backup files, web.config structure
                        if "<?php" in resp.text or "<configuration>" in body_lower or "database" in body_lower or "settings" in body_lower:
                            has_sensitive_signatures = True
                            
                    if has_sensitive_signatures:
                        classification = "sensitive resource"
                    else:
                        classification = "200 normal page"

        # 4. Generate findings based on classification
        if classification == "sensitive resource":
            severity = "Low"
            desc_detail = "exposed config/settings file"
            
            if path == "/.env":
                severity = "Critical"
                desc_detail = "environment variable config file containing potential credentials and secret keys"
            elif path == "/.git":
                severity = "High"
                desc_detail = "git metadata directory, potentially exposing local file revisions and commit structures"
            elif path in ("/config", "/backup", "/config.php", "/web.config", "/settings.py"):
                severity = "High"
                desc_detail = "server configuration or system backup file"
            elif path == "/main.js.map":
                severity = "Low"
                desc_detail = "javascript client source map"

            snippet = resp.text[:120].strip().replace("\n", " ") + "..."
            
            findings.append({
                "vulnerability": f"Sensitive Resource Exposure: {path}",
                "severity": severity,
                "affected_url": url,
                "description": f"The sensitive path '{path}' is publicly accessible and returned actual file contents.",
                "impact": f"Public access to this resource discloses sensitive application internals ({desc_detail}).",
                "exploitation": "An attacker directly requests the resource URL to download raw configuration data or credentials.",
                "recommendation": "Configure the web server to block access to this file, or remove it from the public webroot.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": (
                    f"Request: GET {path}\n"
                    f"HTTP Status: {status}\n"
                    f"Content-Type: {content_type}\n"
                    f"Content-Length: {content_len}\n"
                    f"Response Classification: sensitive resource\n"
                    f"Snippet: {snippet}"
                )
            })
            
        elif classification == "directory listing":
            findings.append({
                "vulnerability": f"Directory Listing Enabled: {path}",
                "severity": "Medium",
                "affected_url": url,
                "description": f"The directory '{path}' allows public listing of its contents.",
                "impact": "Exposes files within the directory, which may include source files, backups, or user uploads.",
                "exploitation": "An attacker browses the directory contents to find files that should remain hidden.",
                "recommendation": "Disable directory indexes in the web server configuration (e.g. 'Options -Indexes' in Apache or 'autoindex off' in Nginx).",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": (
                    f"Request: GET {path}\n"
                    f"HTTP Status: {status}\n"
                    f"Response Classification: directory listing"
                )
            })
            
        elif classification == "static resource" and path in ("/robots.txt", "/sitemap.xml"):
            findings.append({
                "vulnerability": f"Standard Resource Present: {path}",
                "severity": "Info",
                "affected_url": url,
                "description": f"The standard configuration file '{path}' is present and publicly accessible.",
                "impact": "None -- this is standard web architecture for crawler instructions.",
                "exploitation": "N/A",
                "recommendation": "Maintain standard contents and ensure no sensitive paths are exposed.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": (
                    f"Request: GET {path}\n"
                    f"HTTP Status: {status}\n"
                    f"Response Classification: static resource"
                )
            })

        # 5. Extract Server banners for technology disclosure check
        _analyze_server_headers(resp.headers, url, findings)

    return findings


def _test_cors(base_url, findings, timeout):
    try:
        resp = requests.get(base_url, headers=DEFAULT_HEADERS, timeout=timeout)
        aco = resp.headers.get("Access-Control-Allow-Origin", "")
        acc = resp.headers.get("Access-Control-Allow-Credentials", "")
        
        test_origin = "https://attacker-origin.com"
        headers_with_origin = DEFAULT_HEADERS.copy()
        headers_with_origin["Origin"] = test_origin
        
        resp_ref = requests.get(base_url, headers=headers_with_origin, timeout=timeout)
        aco_ref = resp_ref.headers.get("Access-Control-Allow-Origin", "")
        acc_ref = resp_ref.headers.get("Access-Control-Allow-Credentials", "")
        
        if aco == "*" and acc.lower() == "true":
            findings.append({
                "vulnerability": "Insecure CORS: Wildcard with Credentials",
                "severity": "High",
                "affected_url": base_url,
                "description": "The server returns Access-Control-Allow-Origin: * along with Access-Control-Allow-Credentials: true.",
                "impact": "Allows arbitrary origins to read authenticated responses, potentially disclosing sensitive user sessions.",
                "exploitation": "An attacker hosts a script on a third-party site to read data from the target site on behalf of authenticated users.",
                "recommendation": "Do not allow credentials with a wildcard origin. Restrict allowed origins to an explicit, verified whitelist.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": (
                    f"GET / (with Origin header)\n"
                    f"Access-Control-Allow-Origin: *\n"
                    f"Access-Control-Allow-Credentials: true"
                )
            })
        elif aco == "*":
            findings.append({
                "vulnerability": "CORS Permissive Wildcard Configuration",
                "severity": "Info",
                "affected_url": base_url,
                "description": "The server returns Access-Control-Allow-Origin: * (without credentials).",
                "impact": "Any website can load resources from this site, which is expected for public APIs but unsafe for private resources.",
                "exploitation": "An attacker scripts cross-origin requests to fetch public static files or API models.",
                "recommendation": "If this endpoint serves private or user-specific data, restrict the origin value instead of using a wildcard.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": (
                    f"GET /\n"
                    f"Access-Control-Allow-Origin: *\n"
                    f"Access-Control-Allow-Credentials: (not set or false)"
                )
            })
            
        if aco_ref == test_origin and acc_ref.lower() == "true":
            findings.append({
                "vulnerability": "CORS Arbitrary Origin Reflection with Credentials",
                "severity": "High",
                "affected_url": base_url,
                "description": "The server dynamically reflects the Origin header from the request and allows credentials.",
                "impact": "Any website on the internet can read user-specific authenticated sessions from this API.",
                "exploitation": "An attacker crafts a cross-origin script that reads sensitive user profiles when a victim visits their site.",
                "recommendation": "Do not reflect arbitrary Origin headers. Match the Origin header against an explicit whitelist of trusted domains.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": (
                    f"Request: GET / with Origin: {test_origin}\n"
                    f"Access-Control-Allow-Origin: {test_origin}\n"
                    f"Access-Control-Allow-Credentials: true"
                )
            })
        elif aco_ref == test_origin:
            findings.append({
                "vulnerability": "CORS Arbitrary Origin Reflection",
                "severity": "Low",
                "affected_url": base_url,
                "description": "The server dynamically reflects the request Origin header.",
                "impact": "Allows cross-origin reading of unauthenticated responses.",
                "exploitation": "An attacker constructs scripts to read public data cross-origin.",
                "recommendation": "Restrict the CORS access origins to trusted domains.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": (
                    f"Request: GET / with Origin: {test_origin}\n"
                    f"Access-Control-Allow-Origin: {test_origin}"
                )
            })
            
    except requests.RequestException:
        pass


def _analyze_server_headers(headers, url, findings):
    server = headers.get("Server", "")
    x_powered = headers.get("X-Powered-By", "")
    
    if server:
        if re.search(r"\d+\.\d+", server):
            findings.append({
                "vulnerability": "Technology Version Disclosure (Server Banner)",
                "severity": "Low",
                "affected_url": url,
                "description": f"The Server header discloses a detailed version: '{server}'.",
                "impact": "Exposing software versions makes it easier for attackers to identify known vulnerabilities for that build.",
                "exploitation": "An attacker looks up CVE databases for the disclosed software version to plan targeted exploits.",
                "recommendation": "Configure the web server to suppress version banners (e.g., 'ServerTokens ProductOnly' in Apache, 'server_tokens off' in Nginx).",
                "owasp_ref": "A01:2021 - Broken Access Control",
                "evidence": f"HTTP Response Header -> Server: {server}"
            })
        else:
            findings.append({
                "vulnerability": "Server Banner Disclosure",
                "severity": "Info",
                "affected_url": url,
                "description": f"The Server header discloses the platform name: '{server}'.",
                "impact": "Discloses platform brand details.",
                "exploitation": "An attacker identifies the hosting platform or software brand.",
                "recommendation": "If your hosting platform allows it, suppress the server banner for defense-in-depth.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": f"HTTP Response Header -> Server: {server}"
            })
            
    if x_powered:
        if re.search(r"\d+\.\d+", x_powered):
            findings.append({
                "vulnerability": "Technology Version Disclosure (X-Powered-By)",
                "severity": "Low",
                "affected_url": url,
                "description": f"The X-Powered-By header discloses a detailed framework version: '{x_powered}'.",
                "impact": "Disclosing framework versions makes it easier to match specific known vulnerabilities.",
                "exploitation": "An attacker targets specific framework build flaws.",
                "recommendation": "Disable the X-Powered-By header in your application framework settings.",
                "owasp_ref": "A01:2021 - Broken Access Control",
                "evidence": f"HTTP Response Header -> X-Powered-By: {x_powered}"
            })
        else:
            findings.append({
                "vulnerability": "Framework Disclosure (X-Powered-By)",
                "severity": "Info",
                "affected_url": url,
                "description": f"The X-Powered-By header discloses the framework brand: '{x_powered}'.",
                "impact": "Discloses framework type.",
                "exploitation": "Helps the attacker map application technology.",
                "recommendation": "Disable the X-Powered-By header to minimize disclosure.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": f"HTTP Response Header -> X-Powered-By: {x_powered}"
            })
