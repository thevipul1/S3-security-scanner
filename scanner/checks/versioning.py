"""Versioning configuration checks."""

import logging
from typing import Any, Dict

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


def check_versioning(s3_client: boto3.client, bucket_name: str) -> Dict[str, Any]:
    """
    Check if bucket versioning is enabled.

    Args:
        s3_client: boto3 S3 client
        bucket_name: Name of the S3 bucket to check

    Returns:
        Dict with check, status, severity, detail, and remediation
    """
    try:
        response = s3_client.get_bucket_versioning(Bucket=bucket_name)
        status = response.get("Status", "Disabled")

        if status == "Enabled":
            return {
                "check": "Versioning",
                "status": "PASS",
                "severity": "MEDIUM",
                "detail": "Versioning is enabled",
                "remediation": "",
            }

        return {
            "check": "Versioning",
            "status": "FAIL",
            "severity": "MEDIUM",
            "detail": f"Versioning status: {status}",
            "remediation": (
                "Enable versioning. "
                "Go to S3 bucket > Properties > Bucket versioning and enable it."
            ),
        }

    except ClientError as e:
        return {
            "check": "Versioning",
            "status": "ERROR",
            "severity": "MEDIUM",
            "detail": f"Error checking versioning: {str(e)}",
            "remediation": "Verify you have s3:GetBucketVersioning permission",
        }
    except Exception as e:
        return {
            "check": "Versioning",
            "status": "ERROR",
            "severity": "MEDIUM",
            "detail": f"Unexpected error: {str(e)}",
            "remediation": "Check AWS credentials and permissions",
        }