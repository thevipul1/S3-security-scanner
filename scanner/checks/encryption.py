"""Encryption configuration checks."""

import logging
from typing import Any, Dict

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


def check_encryption(s3_client: boto3.client, bucket_name: str) -> Dict[str, Any]:
    """
    Check if bucket has default encryption enabled.

    Args:
        s3_client: boto3 S3 client
        bucket_name: Name of the S3 bucket to check

    Returns:
        Dict with check, status, severity, detail, and remediation
    """
    try:
        response = s3_client.get_bucket_encryption(Bucket=bucket_name)
        rules = response.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])

        if not rules:
            return {
                "check": "Default Encryption",
                "status": "FAIL",
                "severity": "HIGH",
                "detail": "No encryption rules found",
                "remediation": (
                    "Enable default encryption. "
                    "Go to S3 bucket > Properties > Default encryption and enable AES-256 or AWS-KMS."
                ),
            }

        rule = rules[0]
        apply = rule.get("ApplyServerSideEncryptionByDefault", {})
        sse_algorithm = apply.get("SSEAlgorithm", "Unknown")
        kms_key = apply.get("KMSMasterKeyID", "")

        detail = f"Encryption enabled: {sse_algorithm}"
        if kms_key:
            detail += f" (KMS Key: {kms_key[:8]}...)"

        return {
            "check": "Default Encryption",
            "status": "PASS",
            "severity": "HIGH",
            "detail": detail,
            "remediation": "",
        }

    except ClientError as e:
        error_code = e.response.get("Error", {}).get("Code", "")
        if error_code == "ServerSideEncryptionConfigurationNotFoundError":
            return {
                "check": "Default Encryption",
                "status": "FAIL",
                "severity": "HIGH",
                "detail": "No default encryption configured",
                "remediation": (
                    "Enable default encryption. "
                    "Go to S3 bucket > Properties > Default encryption and enable AES-256 or AWS-KMS."
                ),
            }
        return {
            "check": "Default Encryption",
            "status": "ERROR",
            "severity": "HIGH",
            "detail": f"Error checking encryption: {error_code} - {str(e)}",
            "remediation": "Verify you have s3:GetEncryptionConfiguration permission",
        }
    except Exception as e:
        return {
            "check": "Default Encryption",
            "status": "ERROR",
            "severity": "HIGH",
            "detail": f"Unexpected error: {str(e)}",
            "remediation": "Check AWS credentials and permissions",
        }