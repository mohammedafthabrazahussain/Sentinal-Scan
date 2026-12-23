"""
Service-Aware Port Scanner.

Probes target ports to detect open services. For port 80, tests HTTPS redirecting.
For port 8080, queries the service to determine if it is a standard application,
an administrative console (which increases severity), or an unknown port.
"""
import socket
import requests
from urllib.parse import urlparse
from .crawler import DEFAULT_HEADERS

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}

RISKY_PORTS = {21, 23, 445, 3306, 3389}

ADMIN_KEYWORDS = ["tomcat", "manager/html", "coyote", "administration", "dashboard", "admin", "jenkins", "web console"]


def scan(base_url, timeout=1.5):
    host = urlparse(base_url).hostname
    if not host:
        return [], []

    open_ports = []
    
    # Fallback connect scan
    for port in COMMON_PORTS:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                if sock.connect_ex((host, port)) == 0:
                    open_ports.append(port)
        except socket.error:
            continue

    findings = []
    for port in open_ports:
        service = COMMON_PORTS.get(port, "Unknown")
        
        if port == 443:
            findings.append({
                "vulnerability": "Open Port: 443 (HTTPS)",
                "severity": "Info",
                "affected_url": f"{host}:443",
                "description": "Port 443 (HTTPS) is open and accepting TLS connections as expected.",
                "impact": "None -- this is standard secure web delivery.",
                "exploitation": "N/A",
                "recommendation": "No action required.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": f"Successfully opened TCP connection to {host}:443."
            })
            
        elif port == 80:
            redirects_to_https = False
            redirect_target = ""
            try:
                test_url = f"http://{host}/"
                resp = requests.get(test_url, headers=DEFAULT_HEADERS, timeout=3, allow_redirects=False)
                loc = resp.headers.get("Location", "")
                if resp.status_code in (301, 302, 303, 307, 308) and loc.startswith("https://"):
                    redirects_to_https = True
                    redirect_target = loc
            except requests.RequestException:
                pass
                
            if redirects_to_https:
                findings.append({
                    "vulnerability": "Open Port: 80 (HTTP)",
                    "severity": "Info",
                    "affected_url": f"{host}:80",
                    "description": f"Port 80 (HTTP) is open and automatically redirects to HTTPS.",
                    "impact": "None -- unencrypted traffic is safely redirected to HTTPS.",
                    "exploitation": "N/A",
                    "recommendation": "No action required.",
                    "owasp_ref": "A05:2021 - Security Misconfiguration",
                    "evidence": f"HTTP GET http://{host}/ returned status {resp.status_code} redirecting to {redirect_target}."
                })
            else:
                findings.append({
                    "vulnerability": "Open Port: 80 (HTTP) - No HTTPS Redirect",
                    "severity": "Medium",
                    "affected_url": f"{host}:80",
                    "description": "Port 80 (HTTP) is open and serves content without redirecting users to HTTPS.",
                    "impact": "Plaintext traffic can be intercepted, exposing user activities or authentication data.",
                    "exploitation": "An attacker intercepts unencrypted HTTP traffic to capture session tokens.",
                    "recommendation": "Configure the web server to automatically redirect all port 80 traffic to port 443 (HTTPS).",
                    "owasp_ref": "A05:2021 - Security Misconfiguration",
                    "evidence": f"HTTP GET http://{host}/ returned status {resp.status_code} without redirecting to HTTPS."
                })
                
        elif port == 8080:
            # Active service validation for port 8080
            service_uri = f"http://{host}:8080/"
            is_admin = False
            admin_reason = ""
            banner_info = "Unknown"
            
            try:
                resp = requests.get(service_uri, headers=DEFAULT_HEADERS, timeout=4, allow_redirects=True)
                banner_info = f"HTTP {resp.status_code} response"
                server_hdr = resp.headers.get("Server", "")
                if server_hdr:
                    banner_info += f" (Server: {server_hdr})"
                    
                body_lower = resp.text.lower()
                for kw in ADMIN_KEYWORDS:
                    if kw in body_lower or kw in server_hdr.lower():
                        is_admin = True
                        admin_reason = f"Keyword '{kw}' matched in server response/headers."
                        break
            except requests.RequestException:
                pass
                
            if is_admin:
                findings.append({
                    "vulnerability": f"Exposed Administrative Interface on Port 8080",
                    "severity": "High",
                    "affected_url": f"{host}:8080",
                    "description": f"Port 8080 is open and appears to expose an administrative interface: {admin_reason}",
                    "impact": "Exposing administration interfaces publicly increases exposure to brute-force or credential compromises.",
                    "exploitation": "An attacker probes the admin console to execute actions or gain access.",
                    "recommendation": "Restrict firewall access to this port immediately, or disable the interface if not required.",
                    "owasp_ref": "A05:2021 - Security Misconfiguration",
                    "evidence": f"URL: {service_uri}\nProbing result: {banner_info}\nReasoning: {admin_reason}"
                })
            else:
                findings.append({
                    "vulnerability": "Open Port: 8080 (HTTP)",
                    "severity": "Info",
                    "affected_url": f"{host}:8080",
                    "description": f"Port 8080 is open and runs a public HTTP service. No administrative interface was detected.",
                    "impact": "Minimal exposure unless underlying service is vulnerable.",
                    "exploitation": "N/A",
                    "recommendation": "If this service is not intended to be publicly accessible, restrict access.",
                    "owasp_ref": "A05:2021 - Security Misconfiguration",
                    "evidence": f"URL: {service_uri}\nProbing result: {banner_info}"
                })
                
        else:
            # Other ports
            severity = "High" if port in RISKY_PORTS else "Info"
            findings.append({
                "vulnerability": f"Open Port: {port} ({service})",
                "severity": severity,
                "affected_url": f"{host}:{port}",
                "description": f"Port {port} ({service}) is open and accepting connections.",
                "impact": "Exposed services expand the attack surface.",
                "exploitation": "An attacker fingerprints the service and tries to identify vulnerabilities.",
                "recommendation": "If this service is not intended to be publicly accessible, restrict access.",
                "owasp_ref": "A05:2021 - Security Misconfiguration",
                "evidence": f"Opened TCP connection on port {port}."
            })
            
    return findings, open_ports
