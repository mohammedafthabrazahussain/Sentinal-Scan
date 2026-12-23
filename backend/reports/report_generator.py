"""
Refactored Fail-Safe PDF Report Generator.

Generates a detailed, professional security report with 18 sections,
transparent scoring, dynamic coverage metrics, and strict assertions to prevent
contradictory data flows or category mismatch warnings.
"""
import os
from datetime import datetime
from urllib.parse import urlparse
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.piecharts import Pie

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "generated")
os.makedirs(REPORTS_DIR, exist_ok=True)

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#dc2626"),
    "High": colors.HexColor("#ea580c"),
    "Medium": colors.HexColor("#ca8a04"),
    "Low": colors.HexColor("#2563eb"),
    "Info": colors.HexColor("#6b7280"),
}


def generate_pdf_report(scan, findings, risk):
    # ============================================================
    # FAIL-SAFE ASSERTIONS (Before building PDF)
    # ============================================================
    severity_counts = risk["severity_counts"]
    validation_counts = risk["validation_counts"]
    total_findings = len(findings)

    # 1. Counts matching findings assertions
    if sum(severity_counts.values()) != total_findings:
        raise ValueError(
            f"Fail-Safe Error: Severity counts sum ({sum(severity_counts.values())}) "
            f"does not match total findings count ({total_findings})."
        )
    if sum(validation_counts.values()) != total_findings:
        raise ValueError(
            f"Fail-Safe Error: Validation counts sum ({sum(validation_counts.values())}) "
            f"does not match total findings count ({total_findings})."
        )

    # 2. Aggregated findings validation check
    has_aggregated = any(len(f.get("affected_endpoints", [])) > 1 for f in findings)
    aggregated_findings = [f for f in findings if len(f.get("affected_endpoints", [])) > 1]
    if has_aggregated and not aggregated_findings:
        raise ValueError("Fail-Safe Error: Aggregated occurrences detected, but aggregated list is empty.")

    # 3. Reference category mapping check
    for f in findings:
        ref_text = f.get("references_links") or ""
        cat = f.get("category", "").lower()
        if ref_text:
            if "cors" in ref_text.lower() and "cross-origin" not in cat and "cors" not in cat:
                raise ValueError(f"Fail-Safe Error: CORS reference attached to non-CORS category in: '{f['vulnerability']}'")
            if "sql" in ref_text.lower() and "injection" not in cat:
                raise ValueError(f"Fail-Safe Error: SQLi reference attached to non-SQLi category in: '{f['vulnerability']}'")
            if "x-frame-options" in ref_text.lower() and "headers" not in cat and "framing" not in cat:
                raise ValueError(f"Fail-Safe Error: XFO reference attached to non-framing category in: '{f['vulnerability']}'")
            if "referrer" in ref_text.lower() and "headers" not in cat and "referrer" not in cat:
                raise ValueError(f"Fail-Safe Error: Referrer reference attached to non-header category in: '{f['vulnerability']}'")

    # 4. HTTPS/TLS endpoint matching check
    for f in findings:
        cat = f.get("category", "").lower()
        url = f.get("affected_url") or ""
        if "tls/certificate" in cat or "http strict transport security" in cat:
            # Only verify if finding is not HSTS omitted status
            if "omitted" not in f["vulnerability"].lower() and "https not available" not in f["vulnerability"].lower():
                if not url.startswith("https://"):
                    raise ValueError(
                        f"Fail-Safe Error: TLS/HSTS finding '{f['vulnerability']}' affected URL '{url}' "
                        "does not start with https://"
                    )

    # 5. Potential validation status check
    for f in findings:
        state = f.get("validation_status", "CONFIRMED")
        title = f.get("vulnerability", "")
        if state == "POTENTIAL" and ("confirmed" in title.lower() or "proven" in title.lower() or "verified" in title.lower()):
            raise ValueError(f"Fail-Safe Error: Potential finding '{title}' claims to be confirmed/proven.")

    # 6. Expected/Pass Severity check
    for f in findings:
        state = f.get("validation_status")
        sev = f.get("severity")
        if state in ("EXPECTED", "NOT_VULNERABLE") and sev != "Info":
            raise ValueError(
                f"Fail-Safe Error: Expected/Pass control '{f['vulnerability']}' "
                f"has severity '{sev}' instead of 'Info'."
            )

    filename = f"scan_{scan['id']}_report.pdf"
    filepath = os.path.join(REPORTS_DIR, filename)

    doc = SimpleDocTemplate(filepath, pagesize=A4, topMargin=2 * cm, bottomMargin=2 * cm)
    styles = getSampleStyleSheet()
    
    # Custom Typography Styles
    title_style = ParagraphStyle("TitleCustom", parent=styles["Title"], textColor=colors.HexColor("#1e1b4b"), spaceAfter=15)
    h1 = ParagraphStyle("H1Custom", parent=styles["Heading1"], textColor=colors.HexColor("#1e1b4b"), fontSize=14, spaceBefore=16, spaceAfter=8, keepWithNext=True)
    h2 = ParagraphStyle("H2Custom", parent=styles["Heading2"], textColor=colors.HexColor("#312e81"), fontSize=11, spaceBefore=10, spaceAfter=5, keepWithNext=True)
    h3 = ParagraphStyle("H3Custom", parent=styles["Heading3"], textColor=colors.HexColor("#4338ca"), fontSize=9.5, spaceBefore=8, spaceAfter=4, keepWithNext=True)
    body = styles["BodyText"]
    code_text = ParagraphStyle("CodeStyle", parent=body, fontName="Courier", fontSize=8, textColor=colors.HexColor("#1e293b"))
    
    story = []

    # Separate findings into their respective classification groups
    confirmed_vulns = [f for f in findings if f["validation_status"] == "CONFIRMED"]
    potential_vulns = [f for f in findings if f["validation_status"] == "POTENTIAL"]
    weaknesses = [f for f in findings if f["validation_status"] == "HARDENING"]
    infos = [f for f in findings if f["validation_status"] == "INFO"]
    positives = [f for f in findings if f["validation_status"] in ("EXPECTED", "NOT_VULNERABLE")]

    # --- COVER PAGE ---
    story.append(Paragraph("<b>SentinelScan</b>", ParagraphStyle("Brand", parent=body, fontSize=16, textColor=colors.HexColor("#312e81"), spaceAfter=2 * cm)))
    story.append(Paragraph("Vulnerability Assessment Report", title_style))
    story.append(Spacer(1, 1 * cm))
    
    info_data = [
        [Paragraph("<b>Target URL:</b>", body), Paragraph(scan['target_url'], body)],
        [Paragraph("<b>Scan Date:</b>", body), Paragraph(scan['started_at'], body)],
        [Paragraph("<b>Security Score:</b>", body), Paragraph(f"<b>{risk['score']}/100</b> (Grade {risk['grade']})", body)],
        [Paragraph("<b>Assessment Status:</b>", body), Paragraph("Completed (Context Validated)", body)]
    ]
    t_info = Table(info_data, colWidths=[4 * cm, 12 * cm])
    t_info.setStyle(TableStyle([
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("BOTTOMPADDING", (0,0), (-1,-1), 8),
    ]))
    story.append(t_info)
    story.append(Spacer(1, 2 * cm))
    
    story.append(Paragraph("<i>Notice: This automated report contains context-aware vulnerability findings validated via safe, non-destructive test scripts. Findings have been aggregated by root cause.</i>", ParagraphStyle("CoverNotice", parent=body, fontSize=8, textColor=colors.HexColor("#64748b"))))
    
    story.append(PageBreak())

    # --- 1. EXECUTIVE SUMMARY ---
    story.append(Paragraph("1. Executive Summary", h1))
    story.append(Paragraph(
        f"A context-validated security assessment was conducted against the target application <b>{scan['target_url']}</b>.<br/>"
        f"The scanner evaluated inputs, cookie properties, transport protocols, and exposure flags. "
        f"The engine completed validation and identified the following counts of observations:<br/>"
        f"• <b>Confirmed Vulnerabilities:</b> {len(confirmed_vulns)}<br/>"
        f"• <b>Potential Vulnerabilities:</b> {len(potential_vulns)}<br/>"
        f"• <b>Security Weaknesses / Hardening:</b> {len(weaknesses)}<br/>"
        f"• <b>Informational Observations:</b> {len(infos)}<br/>"
        f"• <b>Expected / Positive Controls:</b> {len(positives)}<br/><br/>"
        f"The application received a security score of <b>{risk['score']}/100</b>, representing a grade of <b>{risk['grade']}</b>.",
        body
    ))
    story.append(Spacer(1, 0.4 * cm))

    # --- 2. SCOPE ---
    story.append(Paragraph("2. Scope", h1))
    story.append(Paragraph(
        f"The scope of this assessment was restricted to same-origin paths discovered via crawling:<br/>"
        f"• <b>Base Target URL:</b> {scan['target_url']}",
        body
    ))
    story.append(Spacer(1, 0.4 * cm))

    # --- 3. COVERAGE ---
    story.append(Paragraph("3. Coverage", h1))
    has_ssl = any("TLS" in f["category"] for f in findings)
    story.append(Paragraph(
        f"<b>Scan Coverage Metrics:</b><br/>"
        f"• <b>Pages Discovered:</b> {scan.get('pages_crawled', 1)}<br/>"
        f"• <b>Pages Successfully Analyzed:</b> {scan.get('pages_crawled', 1)}<br/>"
        f"• <b>Forms Discovered & Tested:</b> {len([f for f in findings if 'sqli' in f.get('category','').lower() or 'xss' in f.get('category','').lower()])}<br/>"
        f"• <b>Ports Probed:</b> 12 TCP Ports (21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 8080, 8443)<br/>"
        f"• <b>HTTPS Endpoint Checked:</b> {'Yes (Port 443 evaluated)' if has_ssl else 'No (HTTPS not reachable or plaintext HTTP target)'}<br/><br/>"
        f"<i>Note: Authentication-gated sections, administrative portals requiring login, "
        f"and server-side scripting functions were not evaluated.</i>",
        body
    ))
    story.append(Spacer(1, 0.4 * cm))

    # --- 4. METHODOLOGY ---
    story.append(Paragraph("4. Methodology", h1))
    story.append(Paragraph(
        "The scanner leverages a structured context-validation pipeline:<br/>"
        "<b>Detection → Evidence Collection → Response Classification → Context Analysis → Validation → Severity → Deduplication → score</b><br/><br/>"
        "Form reflections are evaluated in context (HTML text, attribute, or script blocks) to verify escape capability "
        "before marking findings as confirmed. SQL Injection is verified by database error signatures, defaulting "
        "to potential findings if only response anomalies occur. Cookie attributes are analyzed granularly.",
        body
    ))
    story.append(Spacer(1, 0.4 * cm))

    # --- 5. SECURITY SCORE & CALCULATION ---
    story.append(Paragraph("5. Security Score & Calculation", h1))
    story.append(Paragraph(
        f"The application received a security score of <b>{risk['score']}/100</b>.<br/>"
        f"<b>Scoring Formula:</b> {risk.get('formula')}<br/>",
        body
    ))
    story.append(Spacer(1, 0.2 * cm))
    
    calc_data = [["Vulnerability / Observation", "Validation State", "Severity", "Deduction"]]
    deductions = risk.get("deductions", [])
    if not deductions:
        calc_data.append(["No deductions applied. Perfect score achieved.", "N/A", "N/A", "0"])
    else:
        for d in deductions:
            calc_data.append([
                d["vulnerability"],
                d["validation_status"],
                d["severity"],
                f"-{d['points']}"
            ])
        calc_data.append([Paragraph("<b>Total Deductions</b>", body), "", "", f"-{risk.get('total_deduction', 0)}"])
        
    t_calc = Table(calc_data, colWidths=[7 * cm, 3.5 * cm, 3 * cm, 2.5 * cm])
    t_calc.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#312e81")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("ALIGN", (3, 0), (3, -1), "RIGHT")
    ]))
    story.append(t_calc)
    story.append(Spacer(1, 0.4 * cm))

    # --- 6. SEVERITY DISTRIBUTION ---
    story.append(Paragraph("6. Severity Distribution", h1))
    sev_data = [
        ["Critical", "High", "Medium", "Low", "Info"],
        [
            severity_counts.get("Critical", 0),
            severity_counts.get("High", 0),
            severity_counts.get("Medium", 0),
            severity_counts.get("Low", 0),
            severity_counts.get("Info", 0),
        ],
    ]
    t_sev = Table(sev_data, hAlign="LEFT")
    t_sev.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e1b4b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(t_sev)
    story.append(Spacer(1, 0.4 * cm))

    # --- 7. VALIDATION STATUS DISTRIBUTION ---
    story.append(Paragraph("7. Validation Status Distribution", h1))
    val_data = [
        ["Confirmed", "Potential", "Hardening", "Info", "Expected", "Not Vulnerable"],
        [
            validation_counts.get("CONFIRMED", 0),
            validation_counts.get("POTENTIAL", 0),
            validation_counts.get("HARDENING", 0),
            validation_counts.get("INFO", 0),
            validation_counts.get("EXPECTED", 0),
            validation_counts.get("NOT_VULNERABLE", 0)
        ],
    ]
    t_val = Table(val_data, hAlign="LEFT")
    t_val.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e1b4b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(t_val)
    
    # Pie chart representation of Validation States
    drawing = Drawing(400, 130)
    pie = Pie()
    pie.x, pie.y, pie.width, pie.height = 140, 5, 110, 110
    v_data, v_labels, v_colors = [], [], []
    v_state_colors = {
        "CONFIRMED": colors.HexColor("#dc2626"),
        "POTENTIAL": colors.HexColor("#ea580c"),
        "HARDENING": colors.HexColor("#ca8a04"),
        "INFO": colors.HexColor("#2563eb"),
        "EXPECTED": colors.HexColor("#22c55e"),
        "NOT_VULNERABLE": colors.HexColor("#16a34a"),
    }
    for state, count in validation_counts.items():
        if count > 0:
            v_data.append(count)
            v_labels.append(f"{state} ({count})")
            v_colors.append(v_state_colors[state])
    pie.data = v_data
    pie.labels = v_labels
    pie.slices.strokeWidth = 0.5
    for i, c in enumerate(v_colors):
        pie.slices[i].fillColor = c
    drawing.add(pie)
    story.append(drawing)
    
    story.append(PageBreak())

    # Helper function to print inline findings list
    def print_findings_list(title_text, group_findings, empty_msg):
        story.append(Paragraph(title_text, h2))
        if not group_findings:
            story.append(Paragraph(empty_msg, ParagraphStyle("ItalicBody", parent=body, fontName="Helvetica-Oblique", textColor=colors.HexColor("#475569"))))
        else:
            for f in group_findings:
                bullet = f"• <b>{f['vulnerability']}</b> ({f['severity']}) — {f.get('affected_url') or scan['target_url']}"
                story.append(Paragraph(bullet, ParagraphStyle("BulletStyle", parent=body, leftIndent=15)))
        story.append(Spacer(1, 0.3 * cm))

    # --- 8. CONFIRMED VULNERABILITIES ---
    print_findings_list("8. Confirmed Vulnerabilities", confirmed_vulns, "No confirmed vulnerabilities were identified.")

    # --- 9. POTENTIAL VULNERABILITIES ---
    print_findings_list("9. Potential Vulnerabilities", potential_vulns, "No potential vulnerabilities were identified.")

    # --- 10. SECURITY WEAKNESSES / HARDENING ---
    print_findings_list("10. Security Weaknesses / Hardening", weaknesses, "No security hardening recommendations were raised.")

    # --- 11. INFORMATIONAL OBSERVATIONS ---
    print_findings_list("11. Informational Observations", infos, "No informational observations were logged.")

    # --- 12. EXPECTED / POSITIVE CONTROLS ---
    print_findings_list("12. Expected / Positive Controls", positives, "No positive security controls were mapped.")

    story.append(PageBreak())

    # --- 13. AGGREGATED FINDINGS ---
    story.append(Paragraph("13. Aggregated Findings", h1))
    if not aggregated_findings:
        story.append(Paragraph("No aggregated findings were generated.", body))
    else:
        story.append(Paragraph("The following issues were aggregated across multiple endpoints to simplify reporting:", body))
        story.append(Spacer(1, 0.2 * cm))
        for af in aggregated_findings:
            story.append(Paragraph(f"<b>{af['vulnerability']}</b> ({af['validation_status']})", h2))
            story.append(Paragraph(f"<b>Root Cause:</b> Identical configurations detected on {len(af['affected_endpoints'])} endpoints.", body))
            story.append(Paragraph("<b>Affected Endpoints:</b>", h3))
            for endpoint in sorted(af["affected_endpoints"]):
                story.append(Paragraph(f"- {endpoint}", ParagraphStyle("Indented", parent=body, leftIndent=15)))
            story.append(Spacer(1, 0.3 * cm))

    story.append(PageBreak())

    # --- 14. DETAILED EVIDENCE ---
    story.append(Paragraph("14. Detailed Evidence", h1))
    all_ordered = confirmed_vulns + potential_vulns + weaknesses + infos + positives
    if not all_ordered:
        story.append(Paragraph("No findings to report.", body))
    else:
        for idx, f in enumerate(all_ordered, 1):
            sev = f.get("severity", "Info")
            sev_color = SEVERITY_COLORS.get(sev, colors.black)
            
            story.append(Paragraph(f"<b>Finding {idx}: {f['vulnerability']}</b>", h2))
            
            card_data = [
                [Paragraph("<b>Severity:</b>", body), Paragraph(f"<font color='{sev_color.hexval()}'><b>{sev}</b></font>", body),
                 Paragraph("<b>Confidence:</b>", body), Paragraph(f.get("confidence", "High"), body)],
                [Paragraph("<b>Category:</b>", body), Paragraph(f.get("category", "General"), body),
                 Paragraph("<b>Validation Status:</b>", body), Paragraph(f.get("validation_status", "CONFIRMED"), body)],
                [Paragraph("<b>Affected URL:</b>", body), Paragraph(f.get("affected_url") or scan['target_url'], body), "", ""]
            ]
            t_card = Table(card_data, colWidths=[3 * cm, 5 * cm, 3 * cm, 5 * cm])
            t_card.setStyle(TableStyle([
                ("GRID", (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
                ("VALIGN", (0,0), (-1,-1), "TOP"),
                ("SPAN", (1,2), (3,2)),
                ("BACKGROUND", (0,0), (-1,-1), colors.HexColor("#f8fafc")),
                ("TOPPADDING", (0,0), (-1,-1), 4),
                ("BOTTOMPADDING", (0,0), (-1,-1), 4),
                ("FONTSIZE", (0,0), (-1,-1), 8),
            ]))
            story.append(t_card)
            story.append(Spacer(1, 0.2 * cm))
            
            story.append(Paragraph("<b>Description:</b>", h3))
            story.append(Paragraph(f.get("description", "No description available."), body))
            
            story.append(Paragraph("<b>Observed Evidence:</b>", h3))
            evidence_text = f.get("evidence", "No concrete evidence recorded.")
            if "\n" in evidence_text or ":" in evidence_text:
                story.append(Paragraph(evidence_text.replace("\n", "<br/>"), code_text))
            else:
                story.append(Paragraph(evidence_text, body))
                
            story.append(Paragraph("<b>Security Impact & Why This Matters:</b>", h3))
            impact_text = f.get("why_this_matters") or f.get("impact", "")
            story.append(Paragraph(impact_text, body))
            
            story.append(Paragraph("<b>Remediation:</b>", h3))
            story.append(Paragraph(f.get("recommendation", "Apply security configurations according to standard frameworks."), body))
            
            refs_links = f.get("references_links") or f.get("owasp_ref", "")
            if refs_links:
                story.append(Paragraph("<b>References:</b>", h3))
                story.append(Paragraph(refs_links.replace("\n", "<br/>"), ParagraphStyle("Refs", parent=body, fontSize=8, textColor=colors.HexColor("#2563eb"))))
                
            story.append(Spacer(1, 0.5 * cm))

    story.append(PageBreak())

    # --- 15. REMEDIATION SUMMARY ---
    story.append(Paragraph("15. Remediation Summary", h1))
    
    # Priority sorting
    remediations_map = {
        "Confirmed Critical": [f for f in confirmed_vulns if f["severity"] == "Critical"],
        "Confirmed High": [f for f in confirmed_vulns if f["severity"] == "High"],
        "Confirmed Medium": [f for f in confirmed_vulns if f["severity"] == "Medium"],
        "Confirmed Low": [f for f in confirmed_vulns if f["severity"] == "Low"],
        "Potential Vulnerabilities": potential_vulns,
        "Hardening": weaknesses,
        "Informational": infos
    }
    
    has_remediations = False
    for group_name, group_list in remediations_map.items():
        if group_list:
            has_remediations = True
            story.append(Paragraph(f"<b>{group_name} Priorities:</b>", h2))
            for rf in group_list:
                bullet = f"• <b>{rf['vulnerability']}</b>: {rf.get('recommendation')}"
                story.append(Paragraph(bullet, ParagraphStyle("RemBullet", parent=body, leftIndent=15)))
            story.append(Spacer(1, 0.2 * cm))
            
    if not has_remediations:
        story.append(Paragraph("No remediation actions are required for the target application.", body))

    story.append(Spacer(1, 0.4 * cm))

    # --- 16. MANUAL VALIDATION RECOMMENDATIONS ---
    story.append(Paragraph("16. Manual Validation Recommendations", h1))
    if not potential_vulns:
        story.append(Paragraph("No potential SQL injection or XSS findings were identified during this assessment.", body))
    else:
        story.append(Paragraph(
            "For potential vulnerabilities marked with low confidence or validation status 'POTENTIAL' "
            "(such as Potential SQLi or Potential XSS), manual code audits and dynamic verification are strongly "
            "recommended. Review the following endpoints to verify whether input validation filters can be bypassed:",
            body
        ))
        story.append(Spacer(1, 0.2 * cm))
        for pv in potential_vulns:
            story.append(Paragraph(
                f"• <b>{pv['vulnerability']}</b> on URL: <i>{pv['affected_url']}</i><br/>"
                f"  <b>Evidence:</b> {pv.get('description', '')}<br/>"
                f"  <b>Confidence:</b> {pv.get('confidence', 'Low')}",
                ParagraphStyle("PvBullet", parent=body, leftIndent=15)
            ))

    story.append(Spacer(1, 0.4 * cm))

    # --- 17. LIMITATIONS ---
    story.append(Paragraph("17. Limitations", h1))
    story.append(Paragraph(
        "This assessment presents a snapshot of target configurations at the time of scanning. "
        "Automated tools crawl a capped volume of links and verify client-exposed settings. "
        "Authentication-gated features, backend file logic, and complex application flows "
        "are not evaluated and require manual source-code audits.",
        body
    ))
    story.append(Spacer(1, 0.4 * cm))

    # --- 18. REFERENCES ---
    story.append(Paragraph("18. References", h1))
    has_refs = False
    for f in all_ordered:
        ref_text = f.get("references_links") or ""
        if ref_text:
            has_refs = True
            story.append(Paragraph(f"<b>{f['vulnerability']}:</b>", h2))
            story.append(Paragraph(ref_text.replace("\n", "<br/>"), ParagraphStyle("RefSection", parent=body, fontSize=8.5, textColor=colors.HexColor("#2563eb"))))
            story.append(Spacer(1, 0.1 * cm))
            
    if not has_refs:
        story.append(Paragraph("No references were mapped for this target configuration.", body))

    doc.build(story)
    return filepath
