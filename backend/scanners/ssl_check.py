"""
SSL/TLS Certificate and Configuration Analyzer.

Establishes a TLS connection to port 443 of the target host, validating
the certificate validity, trust chain, expiration state, SANs, and protocol version.
"""
import ssl
import socket
from datetime import datetime
from urllib.parse import urlparse

WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}


def check(base_url, timeout=6):
    host = urlparse(base_url).hostname
    if not host:
        return []

    # SSL/TLS findings must reference the HTTPS endpoint explicitly
    affected_url = f"https://{host}:443"
    findings = []
    
    # Establish a default verified SSL context
    context = ssl.create_default_context()
    
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()
                
                # Extract certificate details
                not_before_str = cert.get("notBefore", "")
                not_after_str = cert.get("notAfter", "")
                
                not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                not_before = datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z")
                
                days_left = (not_after - datetime.utcnow()).days
                
                issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                issuer_org = issuer_dict.get("organizationName", issuer_dict.get("commonName", "Unknown CA"))
                
                subject_dict = dict(x[0] for x in cert.get("subject", []))
                subject_cn = subject_dict.get("commonName", "Unknown")
                
                sans = [alt[1] for alt in cert.get("subjectAltName", []) if alt[0] == "DNS"]
                
                evidence = (
                    f"Connection endpoint: {affected_url}\n"
                    f"TLS version: {protocol}\n"
                    f"Certificate Subject CN: {subject_cn}\n"
                    f"Certificate SANs: {', '.join(sans) if sans else 'None'}\n"
                    f"Issuer: {issuer_org}\n"
                    f"Validity Start: {not_before_str}\n"
                    f"Validity End: {not_after_str}\n"
                    f"Expiration State: {'Expired' if days_left < 0 else 'Active'} ({days_left} days remaining)\n"
                    f"Trust validation: Valid Chain\n"
                    f"Hostname validation: Successful (matched {host})"
                )

                if days_left < 0:
                    findings.append({
                        "vulnerability": "SSL Certificate Expired",
                        "severity": "Critical",
                        "affected_url": affected_url,
                        "description": f"The TLS certificate for {host} has expired.",
                        "impact": "Browsers block connections to expired certificates, preventing user access.",
                        "exploitation": "Exposing an expired certificate breaks trust verification.",
                        "recommendation": "Renew the TLS certificate immediately.",
                        "owasp_ref": "A02:2021 - Cryptographic Failures",
                        "evidence": evidence
                    })
                elif days_left < 30:
                    findings.append({
                        "vulnerability": "SSL Certificate Expiring Soon",
                        "severity": "Medium",
                        "affected_url": affected_url,
                        "description": f"The TLS certificate for {host} expires in {days_left} days.",
                        "impact": "Imminent expiration will cause service disruption once validity ends.",
                        "exploitation": "A connection window block is imminent.",
                        "recommendation": "Schedule certificate renewal.",
                        "owasp_ref": "A02:2021 - Cryptographic Failures",
                        "evidence": evidence
                    })

                if protocol in WEAK_PROTOCOLS:
                    findings.append({
                        "vulnerability": "Weak TLS Protocol Version",
                        "severity": "High",
                        "affected_url": affected_url,
                        "description": f"The server negotiated {protocol}, which is deprecated.",
                        "impact": "Weak TLS versions are vulnerable to downgrade attacks and exploit vectors.",
                        "exploitation": "An attacker may force downgrade to intercept data stream.",
                        "recommendation": "Configure server to require TLS 1.2 or TLS 1.3.",
                        "owasp_ref": "A02:2021 - Cryptographic Failures",
                        "evidence": evidence
                    })

                # Positive Control SSL certificate finding
                findings.append({
                    "vulnerability": "SSL Certificate Info",
                    "severity": "Info",
                    "affected_url": affected_url,
                    "description": f"TLS version: {protocol}. Issuer: {issuer_org}. Expires in {days_left} day(s).",
                    "impact": "No issues observed. Encryption settings protect transit confidentiality.",
                    "exploitation": "N/A",
                    "recommendation": "Maintain modern TLS configuration.",
                    "owasp_ref": "A02:2021 - Cryptographic Failures",
                    "evidence": evidence
                })
                
    except ssl.SSLCertVerificationError as exc:
        findings.append({
            "vulnerability": "Invalid / Untrusted SSL Certificate",
            "severity": "High",
            "affected_url": affected_url,
            "description": f"Certificate verification failed for {host}: {exc}.",
            "impact": "Browsers reject untrusted certificates, preventing verified access.",
            "exploitation": "Connection cannot verify server identity.",
            "recommendation": "Install a valid certificate from a trusted Certificate Authority.",
            "owasp_ref": "A02:2021 - Cryptographic Failures",
            "evidence": f"Connection endpoint: {affected_url}\nError: {exc}"
        })
    except (socket.timeout, ConnectionRefusedError, socket.gaierror, OSError):
        if base_url.startswith("https://"):
            findings.append({
                "vulnerability": "HTTPS Not Available",
                "severity": "Medium",
                "affected_url": affected_url,
                "description": "Could not establish a secure TLS connection on port 443.",
                "impact": "Unencrypted HTTP traffic can be intercepted in transit.",
                "exploitation": "Traffic remains plaintext.",
                "recommendation": "Configure the server to support HTTPS on port 443.",
                "owasp_ref": "A02:2021 - Cryptographic Failures",
                "evidence": f"Failed to connect to {affected_url} on port 443."
            })

    return findings
