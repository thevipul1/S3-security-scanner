"""Logging configuration checks."""

import logging
from typing import Any, Dict

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


def check_logging(s3_client: boto3.client, bucket_name: str) -> Dict[str, Any]:
    """
    Check if bucket logging is enabled.

    Args:
        s3_client: boto3 S3 client
        bucket_name: Name of the S3 bucket to check

    Returns:
        Dict with check, status, severity, detail, and remediation
    """
    try:
        response = s3_client.get_bucket_logging(Bucket=bucket_name)
        logging_enabled = response.get("LoggingEnabled")

        if logging_enabled:
            target_bucket = logging_enabled.get("TargetBucket", "Unknown")
            target_prefix = logging_enabled.get("TargetPrefix", "")
            return {
                "check": "Access Logging",
                "status": "PASS",
                "severity": "MEDIUM",
                "detail": f"Logging to: {target_bucket}/{target_prefix}",
                "remediation": "",
            }

        return {
            "check": "Access Logging",
            "status": "FAIL",
            "severity": "MEDIUM",
            "detail": "Logging not enabled",
            "remediation": (
                "Enable access logging. "
                "Go to S3 bucket > Properties > Server access logging and enable it."
            ),
        }

    except ClientError as e:
        return {
            "check": "Access Logging",
            "status": "ERROR",
            "severity": "MEDIUM",
            "detail": f"Error checking logging: {str(e)}",
            "remediation": "Verify you have s3:GetBucketLogging permission",
        }
    except Exception as e:
        return {
            "check": "Access Logging",
            "status": "ERROR",
            "severity": "MEDIUM",
            "detail": f"Unexpected error: {str(e)}",
            "remediation": "Check AWS credentials and permissions",
        }