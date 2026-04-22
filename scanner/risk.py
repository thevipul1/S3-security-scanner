"""Risk scoring utilities."""

from typing import Any, Dict, List

SEVERITY_WEIGHTS = {
    "CRITICAL": 50,
    "HIGH": 30,
    "MEDIUM": 15,
    "LOW": 5,
    "PASS": 0,
}


def calculate_risk_score(scan_results: List[Dict[str, Any]]) -> int:
    """
    Calculate overall risk score (0-100) based on findings.

    Args:
        scan_results: List of bucket scan results

    Returns:
        Risk score (0-100, lower is better)
    """
    penalty = 0

    for bucket_result in scan_results:
        for finding in bucket_result.get("findings", []):
            if finding.get("status") == "FAIL":
                severity = finding.get("severity", "LOW")
                penalty += SEVERITY_WEIGHTS.get(severity, 5)

    return max(0, 100 - penalty)


def get_risk_level(score: int) -> str:
    """
    Get risk level string from score.

    Args:
        score: Risk score (0-100)

    Returns:
        Risk level string
    """
    if score >= 80:
        return "LOW"
    elif score >= 60:
        return "MEDIUM"
    elif score >= 40:
        return "HIGH"
    else:
        return "CRITICAL"


def get_severity_summary(scan_results: List[Dict[str, Any]]) -> Dict[str, int]:
    """
    Get count of findings by severity.

    Args:
        scan_results: List of bucket scan results

    Returns:
        Dict with counts by severity
    """
    summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "PASS": 0}

    for bucket_result in scan_results:
        for finding in bucket_result.get("findings", []):
            status = finding.get("status", "PASS")
            severity = finding.get("severity", "LOW")

            if status == "PASS":
                summary["PASS"] = summary.get("PASS", 0) + 1
            elif status == "FAIL":
                summary[severity] = summary.get(severity, 0) + 1

    return summary