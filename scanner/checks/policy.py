"""Bucket policy security checks."""

import json
import logging
import re
from typing import Any, Dict, List

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

CROSS_ACCOUNT_PATTERNS = [
    r"^arn:aws:iam::(\d{12}):role/",
    r"^arn:aws:iam::(\d{12}):user/",
    r"^arn:aws:cognito-identity:",
    r"^arn:aws:iam::([^:]+):federated-user/",
    r"^arn:aws:iam::([^:]+):root$",
]


def check_bucket_policy(s3_client: boto3.client, bucket_name: str) -> Dict[str, Any]:
    """
    Check bucket policy for dangerous configurations.

    Args:
        s3_client: boto3 S3 client
        bucket_name: Name of the S3 bucket to check

    Returns:
        Dict with check, status, severity, detail, and remediation
    """
    try:
        response = s3_client.get_bucket_policy(Bucket=bucket_name)
        policy = json.loads(response.get("Policy", "{}"))

    except ClientError as e:
        error_code = e.response.get("Error", {}).get("Code", "")
        if error_code == "NoSuchBucketPolicy":
            return {
                "check": "Bucket Policy",
                "status": "PASS",
                "severity": "CRITICAL",
                "detail": "No bucket policy attached",
                "remediation": "",
            }
        return {
            "check": "Bucket Policy",
            "status": "ERROR",
            "severity": "CRITICAL",
            "detail": f"Error checking policy: {error_code} - {str(e)}",
            "remediation": "Verify you have s3:GetBucketPolicy permission",
        }
    except json.JSONDecodeError as e:
        return {
            "check": "Bucket Policy",
            "status": "ERROR",
            "severity": "CRITICAL",
            "detail": f"Invalid JSON in policy: {str(e)}",
            "remediation": "Fix the bucket policy JSON",
        }
    except Exception as e:
        return {
            "check": "Bucket Policy",
            "status": "ERROR",
            "severity": "CRITICAL",
            "detail": f"Unexpected error: {str(e)}",
            "remediation": "Check AWS credentials and permissions",
        }

    findings = []
    statements = policy.get("Statement", [])

    if not isinstance(statements, list):
        statements = [statements]

    for stmt in statements:
        effect = stmt.get("Effect", "")
        if effect != "Allow":
            continue

        principal = stmt.get("Principal", {})
        action = stmt.get("Action", "")
        condition = stmt.get("Condition", None)

        if _is_wildcard_principal(principal):
            findings.append("Wildcard principal (*) allows any IAM principal")

        if _is_wildcard_action(action):
            findings.append("Wildcard action (s3:*) allows all S3 operations")

        if condition is None and _is_wildcard_principal(principal):
            findings.append("Allow statement without conditions has wildcard principal")

    cross_account = check_cross_account(policy)
    if cross_account:
        findings.extend(cross_account)

    if findings:
        return {
            "check": "Bucket Policy",
            "status": "FAIL",
            "severity": "CRITICAL",
            "detail": " | ".join(findings),
            "remediation": (
                "Review and restrict the bucket policy. "
                "Use specific principals instead of wildcards, add conditions, "
                "and avoid granting broad access."
            ),
        }

    return {
        "check": "Bucket Policy",
        "status": "PASS",
        "severity": "CRITICAL",
        "detail": "No dangerous patterns found",
        "remediation": "",
    }


def check_cross_account(policy: Dict[str, Any]) -> List[str]:
    """Check for cross-account access in policy."""
    findings = []
    statements = policy.get("Statement", [])

    if not isinstance(statements, list):
        statements = [statements]

    for stmt in statements:
        principal = stmt.get("Principal", {})
        if isinstance(principal, dict):
            aws_principals = principal.get("AWS", [])
            if isinstance(aws_principals, str):
                aws_principals = [aws_principals]
            for p in aws_principals:
                for pattern in CROSS_ACCOUNT_PATTERNS:
                    if re.match(pattern, p):
                        parts = p.split(":")
                        if len(parts) >= 5:
                            account_id = parts[4]
                            findings.append(f"Cross-account access to: {account_id}")
                            break

    return findings


def _is_wildcard_principal(principal: Any) -> bool:
    """Check if principal contains wildcard."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        if principal.get("*") == "*":
            return True
        for key in ["AWS", "Federated", "Service"]:
            if principal.get(key) == "*":
                return True
    return False


def _is_wildcard_action(action: Any) -> bool:
    """Check if action contains wildcard."""
    if action == "s3:*":
        return True
    if isinstance(action, list):
        for a in action:
            if a == "s3:*":
                return True
    return False