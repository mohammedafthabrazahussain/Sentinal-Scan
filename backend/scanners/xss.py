"""
Context-Aware Reflected XSS Detector.

Submits unique canary strings to form fields and parses response content
to identify reflection contexts and escape capabilities, classifying findings
as POTENTIAL (Low confidence) when execution is unverified.
"""
import uuid
import requests
import html
from .crawler import DEFAULT_HEADERS


def scan_forms(forms, timeout=6):
    findings = []
    for form in forms:
        text_inputs = [i for i in form["inputs"] if i.get("name") and i.get("type") not in ("submit", "button", "hidden", "password")]
        if not text_inputs:
            continue

        # Use an alphanumeric canary to verify reflection presence safely
        canary = f"canary{uuid.uuid4().hex[:8]}"
        payload = f"'\"><{canary}>"
        data = {i["name"]: payload for i in text_inputs}

        try:
            method = form["method"].upper()
            if method == "POST":
                resp = requests.post(form["action"], data=data, headers=DEFAULT_HEADERS, timeout=timeout)
            else:
                resp = requests.get(form["action"], params=data, headers=DEFAULT_HEADERS, timeout=timeout)
        except requests.RequestException:
            continue

        resp_text = resp.text
        
        # Check if the canary is reflected
        if canary in resp_text:
            # Determine Context and Encoding State
            # Safe parsing/indexing of reflection surroundings
            context = "HTML text"
            encoding_state = "unescaped"
            
            # Simple context analysis heuristics
            if f"<{canary}>" in resp_text:
                context = "HTML text"
                encoding_state = "unescaped"
            elif html.escape(f"<{canary}>") in resp_text:
                context = "HTML text"
                encoding_state = "escaped"
            else:
                # Alphanumeric reflected but brackets encoded/filtered
                if canary in resp_text:
                    encoding_state = "filtered / encoded"
                    # Check if inside a script block
                    if re_search_script(canary, resp_text):
                        context = "JavaScript string"
                    elif re_search_attr(canary, resp_text):
                        context = "HTML attribute"
                    else:
                        context = "HTML text"

            # If it's safely encoded, do NOT report as vulnerability (Case A: Not Vulnerable / Info)
            if encoding_state == "escaped":
                continue
                
            # Evidence collection
            param_names = [i["name"] for i in text_inputs]
            
            evidence = (
                f"Endpoint: {form['action']}\n"
                f"HTTP Method: {method}\n"
                f"Parameter(s) tested: {param_names}\n"
                f"Payload: {payload}\n"
                f"Payload category: Simulated XSS tag injection\n"
                f"HTML/JS context: {context}\n"
                f"Encoding state: {encoding_state}\n"
                f"Validation result: Unescaped reflection detected; browser script execution not demonstrated."
            )
            
            findings.append({
                "vulnerability": "Potential XSS - Requires Manual Validation",
                "severity": "Medium",
                "affected_url": form["action"],
                "description": "Unescaped input reflection was detected, but script execution was not demonstrated by the automated test.",
                "impact": "If the surrounding context is executable, script injection could execute arbitrary JavaScript in victim browsers.",
                "exploitation": "Exploitation was not demonstrated by this scan. Manual validation is recommended.",
                "recommendation": "Contextually HTML-encode user inputs before rendering them in response templates. Use a strict Content-Security-Policy (CSP).",
                "owasp_ref": "A03:2021 - Injection (XSS)",
                "evidence": evidence
            })
            
    return findings


def re_search_script(canary, text):
    # Quick check if canary is inside script tags
    try:
        import re
        return bool(re.search(r"<script[^>]*>[^<]*" + re.escape(canary), text, re.IGNORECASE))
    except Exception:
        return False


def re_search_attr(canary, text):
    try:
        import re
        return bool(re.search(r"<\w+\s+[^>]*\w+=\s*['\"][^'\"]*" + re.escape(canary), text, re.IGNORECASE))
    except Exception:
        return False
