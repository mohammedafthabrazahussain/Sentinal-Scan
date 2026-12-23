"""
Transparent Risk Scoring Engine.

Calculates the target security score (0-100) using a transparent deduction model,
counting severity and validation distributions independently.
"""

CONFIRMED_WEIGHTS = {"Critical": 25, "High": 15, "Medium": 7, "Low": 3, "Info": 0}
POTENTIAL_HARDENING_WEIGHTS = {"Critical": 10, "High": 6, "Medium": 3, "Low": 1, "Info": 0}


def score_findings(findings):
    # Initialize distributions
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    validation_counts = {
        "CONFIRMED": 0,
        "POTENTIAL": 0,
        "HARDENING": 0,
        "INFO": 0,
        "EXPECTED": 0,
        "NOT_VULNERABLE": 0
    }
    
    deductions_list = []
    total_deduction = 0

    for f in findings:
        sev = f.get("severity", "Info")
        state = f.get("validation_status", "CONFIRMED")
        title = f.get("vulnerability", "")
        
        # Populate counts directly from finding fields
        if sev in severity_counts:
            severity_counts[sev] += 1
        else:
            severity_counts["Info"] += 1
            
        if state in validation_counts:
            validation_counts[state] += 1
            
        # Calculate deduction points
        pts = 0
        if state == "CONFIRMED":
            pts = CONFIRMED_WEIGHTS.get(sev, 0)
        elif state in ("POTENTIAL", "HARDENING"):
            pts = POTENTIAL_HARDENING_WEIGHTS.get(sev, 0)
            
        if pts > 0:
            total_deduction += pts
            deductions_list.append({
                "vulnerability": title,
                "validation_status": state,
                "severity": sev,
                "points": pts
            })

    # Clamp score safely between 0 and 100
    score = 100 - total_deduction
    score = max(0, min(100, score))
    
    # Assert score bounds to ensure calculation safety
    assert 0 <= score <= 100, f"Calculated score {score} is out of bounds!"

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "counts": severity_counts,  # severity counts
        "severity_counts": severity_counts,
        "validation_counts": validation_counts,
        "total_issues": len(findings),
        "deductions": deductions_list,
        "total_deduction": total_deduction,
        "formula": (
            "Score = 100 - SUM(Deductions) [Clamped 0-100]. "
            "Confirmed Vulnerabilities: Critical (-25), High (-15), Medium (-7), Low (-3). "
            "Potential / Hardening: Critical (-10), High (-6), Medium (-3), Low (-1). "
            "Informational / Expected: 0 deduction."
        )
    }
