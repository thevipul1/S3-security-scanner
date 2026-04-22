"""Block Public Access checks."""

import logging
from typing import Any, Dict

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


def check_block_public_access(s3_client: boto3.client, bucket_name: str) -> Dict[str, Any]:
    """
    Check if Block Public Access is enabled for the bucket.

    Args:
        s3_client: boto3 S3 client
        bucket_name: Name of the S3 bucket to check

    Returns:
        Dict with check, status, severity, detail, and remediation
    """
    try:
        response = s3_client.get_public_access_block(Bucket=bucket_name)
        config = response.get("PublicAccessBlockConfiguration", {})

        settings = {
            "BlockPublicAcls": config.get("BlockPublicAcls", False),
            "IgnorePublicAcls": config.get("IgnorePublicAcls", False),
            "BlockPublicPolicy": config.get("BlockPublicPolicy", False),
            "RestrictPublicBuckets": config.get("RestrictPublicBuckets", False),
        }

        failed_settings = [k for k, v in settings.items() if not v]

        if failed_settings:
            return {
                "check": "Block Public Access",
                "status": "FAIL",
                "severity": "CRITICAL",
                "detail": f"Disabled settings: {', '.join(failed_settings)}",
                "remediation": (
                    "Enable all Block Public Access settings. "
                    "Go to S3 bucket > Permissions > Block all public access and enable all settings."
                ),
            }

        return {
            "check": "Block Public Access",
            "status": "PASS",
            "severity": "CRITICAL",
            "detail": "All Block Public Access settings are enabled",
            "remediation": "",
        }

    except ClientError as e:
        error_code = e.response.get("Error", {}).get("Code", "")
        if error_code == "NoSuchPublicAccessBlockConfiguration":
            return {
                "check": "Block Public Access",
                "status": "FAIL",
                "severity": "CRITICAL",
                "detail": "No Block Public Access configuration found",
                "remediation": (
                    "Enable Block Public Access. "
                    "Go to S3 bucket > Permissions > Block all public access and enable all settings."
                ),
            }
        return {
            "check": "Block Public Access",
            "status": "ERROR",
            "severity": "CRITICAL",
            "detail": f"Error checking BPA: {error_code} - {str(e)}",
            "remediation": "Verify you have s3:GetPublicAccessBlock permission",
        }
    except Exception as e:
        return {
            "check": "Block Public Access",
            "status": "ERROR",
            "severity": "CRITICAL",
            "detail": f"Unexpected error: {str(e)}",
            "remediation": "Check AWS credentials and permissions",
        }