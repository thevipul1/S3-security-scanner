"""AWS authentication and permission validation."""

import datetime
import logging
import pathlib
import shutil
import secrets
import time
from typing import Any, Dict, List, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, ProfileNotFound

logger = logging.getLogger(__name__)

AUDIT_LOG_FILE = "scan_audit.log"
AUDIT_LOG_MAX_SIZE = 10 * 1024 * 1024
AUDIT_LOG_MAX_FILES = 5

REQUIRED_PERMISSIONS = [
    "s3:ListAllMyBuckets",
    "s3:GetBucketAcl",
    "s3:GetBucketPolicy",
    "s3:GetBucketPolicyStatus",
    "s3:GetEncryptionConfiguration",
    "s3:GetBucketVersioning",
    "s3:GetBucketLogging",
    "s3:GetPublicAccessBlock",
]

BOTO3_CONFIG = Config(
    connect_timeout=30,
    read_timeout=60,
    retries={"max_attempts": 3, "mode": "standard"},
)


def get_s3_client(
    profile: Optional[str] = None,
    region: str = "us-east-1",
    role_arn: Optional[str] = None,
) -> boto3.client:
    """
    Create and return an S3 client with optional profile and role assumption.

    Args:
        profile: AWS profile name from ~/.aws credentials
        region: AWS region (default: us-east-1)
        role_arn: IAM role ARN to assume

    Returns:
        boto3 S3 client
    """
    session_kwargs = {"region_name": region}

    if profile:
        try:
            session_kwargs["profile_name"] = profile
        except ProfileNotFound as e:
            logger.error(f"AWS profile '{profile}' not found: {e}")
            raise

    session = boto3.Session(**session_kwargs)

    if role_arn:
        try:
            timestamp = int(time.time())
            random_suffix = secrets.token_hex(4)
            base_name = f"s3-scanner-{timestamp}-{random_suffix}"
            session_name = base_name[:64]
            sts = session.client("sts")
            response = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)
            credentials = response["Credentials"]
            session = boto3.Session(
                aws_access_key_id=credentials["AccessKeyId"],
                aws_secret_access_key=credentials["SecretAccessKey"],
                aws_session_token=credentials["SessionToken"],
                region_name=region,
            )
            _audit_log(f"Role assumed: {role_arn}", "INFO")
        except ClientError as e:
            logger.error(f"Failed to assume role '{role_arn}': {e}")
            _audit_log(f"Role assumption failed: {role_arn} - {e}", "ERROR")
            raise

    return session.client("s3", region_name=region, config=BOTO3_CONFIG)


def validate_permissions(s3_client: boto3.client) -> bool:
    """
    Check if we have the required S3 permissions.

    Args:
        s3_client: boto3 S3 client

    Returns:
        True if permissions are valid, False otherwise
    """
    try:
        s3_client.list_buckets()
        _audit_log("Permission validation: list_buckets OK", "INFO")
        return True
    except ClientError as e:
        error_code = e.response.get("Error", {}).get("Code", "Unknown")
        error_msg = e.response.get("Error", {}).get("Message", "")
        logger.error(f"Permission validation failed: {error_code} - {error_msg}")
        _audit_log(f"Permission validation failed: {error_code} - {error_msg}", "ERROR")
        return False
    except BotoCoreError as e:
        logger.error(f"Permission validation failed: {e}")
        _audit_log(f"Permission validation failed: {e}", "ERROR")
        return False


def _audit_log(message: str, level: str = "INFO") -> None:
    """Log AWS API operations for audit purposes."""
    try:
        log_path = pathlib.Path(AUDIT_LOG_FILE).resolve()

        if not log_path.parent.exists():
            log_path.parent.mkdir(parents=True, exist_ok=True)

        if log_path.exists() and log_path.stat().st_size >= AUDIT_LOG_MAX_SIZE:
            _rotate_audit_logs()

        with open(log_path, "a") as f:
            timestamp = datetime.datetime.utcnow().isoformat()
            f.write(f"[{timestamp}] [{level}] {message}\n")
    except Exception as e:
        logger.warning(f"Failed to write audit log: {e}")


def _rotate_audit_logs() -> None:
    """Rotate audit logs when max size is reached."""
    log_path = pathlib.Path(AUDIT_LOG_FILE).resolve()

    for i in range(AUDIT_LOG_MAX_FILES - 1, 0, -1):
        old_file = log_path.with_suffix(f".{i}")
        new_file = log_path.with_suffix(f".{i + 1}")
        if old_file.exists():
            if new_file.exists():
                new_file.unlink()
            shutil.move(str(old_file), str(new_file))

    archive_file = log_path.with_suffix(".1")
    if log_path.exists():
        if archive_file.exists():
            archive_file.unlink()
        shutil.move(str(log_path), str(archive_file))