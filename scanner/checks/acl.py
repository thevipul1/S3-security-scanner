"""ACL security checks."""

import logging
from typing import Any, Dict

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


def check_public_acl(s3_client: boto3.client, bucket_name: str) -> Dict[str, Any]:
    """
    Check if bucket ACL allows public access.

    Args:
        s3_client: boto3 S3 client
        bucket_name: Name of the S3 bucket to check

    Returns:
        Dict with check, status, severity, detail, and remediation
    """
    try:
        response = s3_client.get_bucket_acl(Bucket=bucket_name)
        grants = response.get("Grants", [])

        public_users = []
        for grant in grants:
            grantee = grant.get("Grantee", {})
            uri = grantee.get("URI", "")

            if "AllUsers" in uri:
                public_users.append("AllUsers (Anonymous)")
            elif "AuthenticatedUsers" in uri:
                public_users.append("AuthenticatedUsers")

        if public_users:
            return {
                "check": "Public ACL",
                "status": "FAIL",
                "severity": "HIGH",
                "detail": f"Public access granted to: {', '.join(public_users)}",
                "remediation": (
                    "Remove public access grants from ACL. "
                    "Go to S3 bucket > Permissions > Access Control List and remove grants to AllUsers or AuthenticatedUsers."
                ),
            }

        return {
            "check": "Public ACL",
            "status": "PASS",
            "severity": "HIGH",
            "detail": "No public access found in ACL",
            "remediation": "",
        }

    except ClientError as e:
        error_response = e.response if hasattr(e, "response") else {}
        error_data = error_response.get("Error", {})
        error_code = error_data.get("Code", "Unknown")
        return {
            "check": "Public ACL",
            "status": "ERROR",
            "severity": "HIGH",
            "detail": f"Error checking ACL: {error_code} - {str(e)}",
            "remediation": "Verify you have s3:GetBucketAcl permission",
        }
    except Exception as e:
        return {
            "check": "Public ACL",
            "status": "ERROR",
            "severity": "HIGH",
            "detail": f"Unexpected error: {str(e)}",
            "remediation": "Check AWS credentials and permissions",
        }