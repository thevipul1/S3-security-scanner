"""Main scanner module."""

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any, Dict, List

from botocore.exceptions import ClientError

from scanner.checks import acl, bpa, encryption, logging as s3_logging, policy, versioning

logger = logging.getLogger(__name__)

ALL_CHECKS = [
    bpa.check_block_public_access,
    acl.check_public_acl,
    encryption.check_encryption,
    versioning.check_versioning,
    s3_logging.check_logging,
    policy.check_bucket_policy,
]

MIN_REQUEST_INTERVAL = 0.1
MAX_WORKERS_DEFAULT = 10
MAX_WORKERS_LIMIT = 50


def scan_single_bucket(s3_client: boto3.client, bucket_name: str) -> Dict[str, Any]:
    """
    Run all security checks on a single bucket.

    Args:
        s3_client: boto3 S3 client
        bucket_name: Name of the bucket to scan

    Returns:
        Dict with bucket name, timestamp, and findings list
    """
    results = {
        "bucket_name": bucket_name,
        "timestamp": datetime.utcnow().isoformat(),
        "findings": [],
    }

    for check_func in ALL_CHECKS:
        try:
            time.sleep(MIN_REQUEST_INTERVAL)
            finding = check_func(s3_client, bucket_name)
            results["findings"].append(finding)
        except ClientError as e:
            error_response = e.response if hasattr(e, "response") else {}
            error_data = error_response.get("Error", {})
            error_code = error_data.get("Code", "Unknown")
            logger.error(f"Error in {check_func.__name__} for {bucket_name}: {error_code}")
            results["findings"].append({
                "check": check_func.__name__,
                "status": "ERROR",
                "severity": "HIGH",
                "detail": f"AWS error for {bucket_name}: {error_code}",
                "remediation": "Verify bucket access permissions",
            })
        except ValueError as e:
            logger.error(f"Validation error in {check_func.__name__} for {bucket_name}: {e}")
            results["findings"].append({
                "check": check_func.__name__,
                "status": "ERROR",
                "severity": "HIGH",
                "detail": f"Validation error: {str(e)}",
                "remediation": "Check input parameters",
            })

    return results


def scan_buckets_parallel(
    s3_client: boto3.client, buckets: List[str], max_workers: int = MAX_WORKERS_DEFAULT
) -> List[Dict[str, Any]]:
    """
    Scan multiple buckets in parallel.

    Args:
        s3_client: boto3 S3 client
        buckets: List of bucket names
        max_workers: Maximum concurrent scans

    Returns:
        List of scan results for each bucket
    """
    if max_workers < 1:
        max_workers = 1
    elif max_workers > MAX_WORKERS_LIMIT:
        max_workers = MAX_WORKERS_LIMIT

    results = []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_bucket = {
            executor.submit(scan_single_bucket, s3_client, bucket): bucket
            for bucket in buckets
        }

        for future in as_completed(future_to_bucket):
            bucket = future_to_bucket[future]
            try:
                result = future.result()
                results.append(result)
                logger.info(f"Completed scan for: {bucket}")
            except Exception as e:
                logger.error(f"Failed to scan {bucket}: {e}")
                results.append({
                    "bucket_name": bucket,
                    "timestamp": datetime.utcnow().isoformat(),
                    "findings": [{
                        "check": "Scan",
                        "status": "ERROR",
                        "severity": "HIGH",
                        "detail": f"Scan failed: {str(e)}",
                        "remediation": "Check bucket accessibility",
                    }],
                })

    return results