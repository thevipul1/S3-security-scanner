"""Bucket discovery utilities."""

import logging
import re
from typing import List, Optional

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

S3_BUCKET_NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9.-]{2,254}[a-z0-9]$")
S3_BUCKET_NAME_MAX_LENGTH = 63


def discover_buckets(
    s3_client: boto3.client, bucket_name: Optional[str] = None, all_buckets: bool = False
) -> List[str]:
    """
    Discover buckets to scan.

    Args:
        s3_client: boto3 S3 client
        bucket_name: Specific bucket name (mutually exclusive with all_buckets)
        all_buckets: Scan all accessible buckets

    Returns:
        List of bucket names to scan

    Raises:
        ValueError: If both bucket_name and all_buckets are specified
    """
    if bucket_name and all_buckets:
        raise ValueError("Cannot specify both --bucket and --all-buckets")

    if bucket_name:
        validate_bucket_name(bucket_name)
        validate_bucket_exists(s3_client, bucket_name)
        logger.info(f"Scanning single bucket: {bucket_name}")
        return [bucket_name]

    try:
        response = s3_client.list_buckets()
        buckets = [b["Name"] for b in response.get("Buckets", [])]
        logger.info(f"Found {len(buckets)} buckets to scan")
        return buckets if all_buckets else []
    except ClientError as e:
        logger.error(f"Failed to list buckets: {e}")
        raise


def get_bucket_region(s3_client: boto3.client, bucket_name: str) -> str:
    """
    Get the region of a bucket.

    Args:
        s3_client: boto3 S3 client
        bucket_name: Name of the bucket

    Returns:
        Region string (defaults to us-east-1 if unknown)
    """
    try:
        region = s3_client.get_bucket_location(Bucket=bucket_name).get("LocationConstraint")
        return region if region else "us-east-1"
    except ClientError:
        return "us-east-1"


def validate_bucket_name(bucket_name: str) -> bool:
    """
    Validate bucket name follows S3 naming conventions.

    Args:
        bucket_name: Name to validate

    Returns:
        True if valid

    Raises:
        ValueError: If bucket name is invalid
    """
    if not bucket_name:
        raise ValueError("Bucket name cannot be empty")

    if len(bucket_name) > S3_BUCKET_NAME_MAX_LENGTH:
        raise ValueError(f"Bucket name exceeds {S3_BUCKET_NAME_MAX_LENGTH} characters")

    if not S3_BUCKET_NAME_PATTERN.match(bucket_name):
        raise ValueError(
            f"Invalid bucket name '{bucket_name}'. "
            "Must start with lowercase letter/number, end with lowercase letter/number, "
            "contain only lowercase letters, numbers, dots, hyphens."
        )

    forbidden_patterns = ["..", ".-", ".-."]
    for pattern in forbidden_patterns:
        if pattern in bucket_name:
            raise ValueError(f"Bucket name cannot contain consecutive '{pattern}'")

    return True


def validate_bucket_exists(s3_client: boto3.client, bucket_name: str) -> bool:
    """
    Validate that a bucket exists and is accessible.

    Args:
        s3_client: boto3 S3 client
        bucket_name: Name of the bucket to validate

    Returns:
        True if bucket exists

    Raises:
        ClientError: If bucket doesn't exist or access denied
    """
    try:
        s3_client.head_bucket(Bucket=bucket_name)
        return True
    except ClientError as e:
        error_code = e.response.get("Error", {}).get("Code", "")
        if error_code == "404":
            raise ValueError(f"Bucket '{bucket_name}' not found")
        if error_code == "403":
            raise ValueError(f"Access denied to bucket '{bucket_name}'")
        raise