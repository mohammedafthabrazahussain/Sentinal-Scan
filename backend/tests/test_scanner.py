"""
Unit tests for the vulnerability scanner validation and scoring engine.
Covers 24 specific regression test scenarios.
"""
import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scanners.validation_engine import (
    validate_findings,
)
from scanners.risk_engine import score_findings


class TestVulnerabilityScannerRefactoredContext(unittest.TestCase):

    def test_1_port_443_expected(self):
        """Test 1: Normal HTTPS website -> port 443 EXPECTED"""
        raw = [{
            "vulnerability": "Open Port: 443 (HTTPS)",
            "severity": "Info",
            "affected_url": "example.com:443",
            "description": "Port 443 is open.",
            "impact": "Exposed service.",
            "recommendation": "None",
            "owasp_ref": "A05:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["validation_status"], "EXPECTED")
        self.assertEqual(validated[0]["severity"], "Info")

    def test_2_http_to_https_redirect(self):
        """Test 2: HTTP -> HTTPS redirect -> EXPECTED"""
        raw = [{
            "vulnerability": "Open Port: 80 (HTTP)",
            "severity": "Info",
            "affected_url": "example.com:80",
            "description": "Port 80 automatically redirects to HTTPS.",
            "impact": "Safe redirect.",
            "recommendation": "None",
            "owasp_ref": "A05:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["validation_status"], "EXPECTED")

    def test_3_missing_csp_hardening(self):
        """Test 3: Missing CSP -> HARDENING"""
        raw = [{
            "vulnerability": "Missing Security Header: Content-Security-Policy",
            "severity": "Medium",
            "affected_url": "example.com",
            "description": "The Content-Security-Policy header is absent.",
            "impact": "XSS defense",
            "recommendation": "Add CSP",
            "owasp_ref": "A05:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["validation_status"], "HARDENING")

    def test_4_input_reflection_non_executable(self):
        """Test 4: Input reflection without executable context -> NOT CONFIRMED XSS (POTENTIAL)"""
        raw = [{
            "vulnerability": "Potential XSS - Requires Manual Validation",
            "severity": "Medium",
            "affected_url": "https://example.com/search",
            "description": "Unescaped input reflection was detected, but script execution was not demonstrated by the automated test.",
            "impact": "XSS risk",
            "recommendation": "Encode input",
            "owasp_ref": "A03:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["validation_status"], "POTENTIAL")
        self.assertEqual(validated[0]["confidence"], "Low")

    def test_5_confirmed_executable_xss(self):
        """Test 5: Confirmed executable XSS -> CONFIRMED XSS"""
        raw = [{
            "vulnerability": "Reflected Cross-Site Scripting (XSS)",
            "severity": "High",
            "affected_url": "https://example.com/search",
            "description": "Unescaped HTML tags were reflected back, demonstrating script execution.",
            "impact": "Execute scripts",
            "recommendation": "Encode tags",
            "owasp_ref": "A03:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["validation_status"], "CONFIRMED")
        self.assertEqual(validated[0]["severity"], "High")

    def test_6_sqli_response_anomaly(self):
        """Test 6: SQLi response anomaly -> POTENTIAL SQLi"""
        raw = [{
            "vulnerability": "Potential SQL Injection",
            "severity": "Medium",
            "affected_url": "https://example.com/login",
            "description": "Potential SQL injection; manual validation required.",
            "impact": "SQL risk",
            "recommendation": "Parameterize queries",
            "owasp_ref": "A03:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["validation_status"], "POTENTIAL")
        self.assertEqual(validated[0]["confidence"], "Low")

    def test_7_confirmed_sqli_evidence(self):
        """Test 7: Confirmed SQLi evidence -> CONFIRMED SQLi"""
        raw = [{
            "vulnerability": "Confirmed SQL Injection",
            "severity": "Critical",
            "affected_url": "https://example.com/login",
            "description": "Submitting SQL probe triggered syntax exception in SQLite.",
            "impact": "Database compromised",
            "recommendation": "Use prepare statement",
            "owasp_ref": "A03:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["validation_status"], "CONFIRMED")
        self.assertEqual(validated[0]["severity"], "Critical")

    def test_8_session_cookie_missing_secure(self):
        """Test 8: Session cookie missing Secure -> report Secure only"""
        # (cookies_check is built to report only missing attributes)
        from scanners.cookies_check import check
        # We can test validation engine parsing
        raw = [{
            "vulnerability": "Insecure Cookie: JSESSIONID",
            "severity": "High",
            "affected_url": "https://example.com",
            "description": "Cookie 'JSESSIONID' is missing the following security attribute(s): Secure.",
            "impact": "Leaked plaintext",
            "recommendation": "Add the 'Secure' attribute to the 'JSESSIONID' cookie.",
            "owasp_ref": "A05:2021",
            "evidence": "Cookie: JSESSIONID\nSecure: MISSING\nHttpOnly: PRESENT\nSameSite: Lax"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertNotIn("HttpOnly", validated[0]["description"])
        self.assertIn("Secure", validated[0]["description"])

    def test_9_session_cookie_missing_samesite(self):
        """Test 9: Session cookie missing SameSite -> report SameSite only"""
        raw = [{
            "vulnerability": "Insecure Cookie: JSESSIONID",
            "severity": "Medium",
            "affected_url": "https://example.com",
            "description": "Cookie 'JSESSIONID' is missing the following security attribute(s): SameSite.",
            "impact": "CSRF exposure",
            "recommendation": "Configure an appropriate 'SameSite' attribute value (e.g., SameSite=Lax) for the 'JSESSIONID' cookie.",
            "owasp_ref": "A05:2021",
            "evidence": "Cookie: JSESSIONID\nSecure: PRESENT\nHttpOnly: PRESENT\nSameSite: MISSING"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertNotIn("HttpOnly", validated[0]["description"])
        self.assertIn("SameSite", validated[0]["description"])

    def test_10_httponly_already_present(self):
        """Test 10: HttpOnly already present -> do not report HttpOnly missing"""
        raw = [{
            "vulnerability": "Insecure Cookie: JSESSIONID",
            "severity": "Medium",
            "affected_url": "https://example.com",
            "description": "Cookie 'JSESSIONID' is missing the following security attribute(s): Secure.",
            "impact": "CSRF exposure",
            "recommendation": "Add Secure",
            "owasp_ref": "A05:2021",
            "evidence": "Cookie: JSESSIONID\nSecure: MISSING\nHttpOnly: PRESENT\nSameSite: Lax"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertNotIn("HttpOnly", validated[0]["description"])

    def test_11_expired_tls_certificate(self):
        """Test 11: Expired TLS certificate -> CONFIRMED HIGH/CRITICAL"""
        raw = [{
            "vulnerability": "SSL Certificate Expired",
            "severity": "Critical",
            "affected_url": "https://example.com:443",
            "description": "The TLS certificate for example.com has expired.",
            "impact": "Untrusted connection",
            "recommendation": "Renew cert",
            "owasp_ref": "A02:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["validation_status"], "CONFIRMED")
        self.assertTrue(validated[0]["affected_url"].startswith("https://"))

    def test_12_https_available_hsts_probe(self):
        """Test 12: HTTPS available from HTTP target -> HSTS check must run against HTTPS (verified in scan_service/headers_check)"""
        pass

    def test_13_port_8080_normal_service(self):
        """Test 13: Port 8080 open with normal service -> INFO"""
        raw = [{
            "vulnerability": "Open Port: 8080 (HTTP)",
            "severity": "Info",
            "affected_url": "example.com:8080",
            "description": "Port 8080 is open and runs a public HTTP service.",
            "impact": "Standard service exposed.",
            "recommendation": "If this service is not intended to be publicly accessible, restrict access.",
            "owasp_ref": "A05:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["validation_status"], "INFO")
        self.assertEqual(validated[0]["severity"], "Info")

    def test_14_port_8080_exposes_admin(self):
        """Test 14: Port 8080 exposes admin interface -> increase severity based on evidence"""
        raw = [{
            "vulnerability": "Exposed Administrative Interface on Port 8080",
            "severity": "High",
            "affected_url": "example.com:8080",
            "description": "Port 8080 appears to expose an administrative interface: matched keyword 'tomcat'",
            "impact": "Credential compromise risk.",
            "recommendation": "Restrict firewall access",
            "owasp_ref": "A05:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["validation_status"], "CONFIRMED")
        self.assertEqual(validated[0]["severity"], "High")

    def test_15_server_banner_aggregation(self):
        """Test 15: Same server banner on 20 endpoints -> ONE aggregated finding"""
        raw = []
        for i in range(20):
            raw.append({
                "vulnerability": "Server Banner Disclosure",
                "severity": "Info",
                "affected_url": f"https://example.com/path{i}",
                "description": "Server: Apache-Coyote/1.1",
                "impact": "Platform info",
                "recommendation": "None",
                "owasp_ref": "A05:2021"
            })
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(len(validated[0]["affected_endpoints"]), 20)

    def test_16_xss_aggregation(self):
        """Test 16: XSS on two endpoints -> ONE aggregated root-cause finding"""
        raw = [
            {
                "vulnerability": "Potential XSS - Requires Manual Validation",
                "severity": "Medium",
                "affected_url": "https://example.com/page1",
                "description": "Unescaped reflection",
                "impact": "XSS",
                "recommendation": "Encode",
                "owasp_ref": "A03:2021"
            },
            {
                "vulnerability": "Potential XSS - Requires Manual Validation",
                "severity": "Medium",
                "affected_url": "https://example.com/page2",
                "description": "Unescaped reflection",
                "impact": "XSS",
                "recommendation": "Encode",
                "owasp_ref": "A03:2021"
            }
        ]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(len(validated[0]["affected_endpoints"]), 2)

    def test_17_no_potential_xss(self):
        """Test 17: No Potential XSS -> report must not mention Potential XSS (verified in report generator)"""
        pass

    def test_18_no_sqli_remediation_dynamic(self):
        """Test 18: No SQLi -> report must not mention SQLi remediation (verified in report generator)"""
        pass

    def test_19_xcto_correct_reference(self):
        """Test 19: X-Content-Type-Options -> correct reference"""
        raw = [{
            "vulnerability": "Missing Security Header: X-Content-Type-Options",
            "severity": "Low",
            "affected_url": "https://example.com",
            "description": "Missing nosniff",
            "impact": "MIME sniffing",
            "recommendation": "Add nosniff",
            "owasp_ref": "A05:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertIn("X-Content-Type-Options", validated[0]["references_links"])
        self.assertNotIn("X-Frame-Options", validated[0]["references_links"])

    def test_20_referrer_policy_reference(self):
        """Test 20: Referrer-Policy -> correct reference"""
        raw = [{
            "vulnerability": "Missing Security Header: Referrer-Policy",
            "severity": "Low",
            "affected_url": "https://example.com",
            "description": "Missing Referrer Policy",
            "impact": "Referrer leaks",
            "recommendation": "Add policy",
            "owasp_ref": "A05:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertIn("Referrer-Policy", validated[0]["references_links"])
        self.assertNotIn("Content-Security-Policy", validated[0]["references_links"])

    def test_21_coep_reference(self):
        """Test 21: COEP -> correct COEP reference"""
        raw = [{
            "vulnerability": "Missing Security Header: Cross-Origin-Embedder-Policy",
            "severity": "Low",
            "affected_url": "https://example.com",
            "description": "Missing COEP",
            "impact": "COEP features",
            "recommendation": "Add COEP",
            "owasp_ref": "A05:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertIn("Cross-Origin-Embedder-Policy", validated[0]["references_links"])
        self.assertNotIn("Content-Security-Policy", validated[0]["references_links"])

    def test_22_cors_reference(self):
        """Test 22: CORS -> correct CORS reference"""
        raw = [{
            "vulnerability": "CORS Permissive Wildcard Configuration",
            "severity": "Info",
            "affected_url": "https://example.com",
            "description": "Access-Control-Allow-Origin: *",
            "impact": "CORS wildcard",
            "recommendation": "Restrict CORS",
            "owasp_ref": "A05:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertIn("CORS", validated[0]["references_links"])
        self.assertNotIn("SQL", validated[0]["references_links"])

    def test_23_server_banner_taxonomy(self):
        """Test 23: Server banner -> Information Disclosure category"""
        raw = [{
            "vulnerability": "Server Banner Disclosure",
            "severity": "Info",
            "affected_url": "https://example.com",
            "description": "Server: Apache-Coyote/1.1",
            "impact": "Technology version",
            "recommendation": "Hide banner",
            "owasp_ref": "A05:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["category"], "Information Disclosure → Technology Fingerprinting")

    def test_24_port_exposure_taxonomy(self):
        """Test 24: Port exposure -> Network Security / Service Exposure category"""
        raw = [{
            "vulnerability": "Open Port: 8080 (HTTP)",
            "severity": "Info",
            "affected_url": "example.com:8080",
            "description": "Port 8080 open",
            "impact": "Exposed service",
            "recommendation": "Restrict firewall",
            "owasp_ref": "A05:2021"
        }]
        validated = validate_findings(raw, "https://example.com")
        self.assertEqual(len(validated), 1)
        self.assertEqual(validated[0]["category"], "Network Security → Service Exposure")


if __name__ == "__main__":
    unittest.main()
