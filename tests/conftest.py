"""Pytest fixtures for S3 security scanner tests."""

import os
from typing import Generator

import boto3
import pytest
from moto import mock_aws


@pytest.fixture
def aws_credentials():
    """Set up mock AWS credentials via moto with proper cleanup."""
    original_key = os.environ.get("AWS_ACCESS_KEY_ID")
    original_secret = os.environ.get("AWS_SECRET_ACCESS_KEY")
    original_token = os.environ.get("AWS_SECURITY_TOKEN")
    original_session = os.environ.get("AWS_SESSION_TOKEN")
    original_region = os.environ.get("AWS_DEFAULT_REGION")

    os.environ["AWS_ACCESS_KEY_ID"] = "testing"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
    os.environ["AWS_DEFAULT_REGION"] = "us-east-1"

    if "AWS_SECURITY_TOKEN" in os.environ:
        del os.environ["AWS_SECURITY_TOKEN"]
    if "AWS_SESSION_TOKEN" in os.environ:
        del os.environ["AWS_SESSION_TOKEN"]

    yield

    os.environ.pop("AWS_ACCESS_KEY_ID", None)
    os.environ.pop("AWS_SECRET_ACCESS_KEY", None)
    os.environ.pop("AWS_SECURITY_TOKEN", None)
    os.environ.pop("AWS_SESSION_TOKEN", None)
    os.environ.pop("AWS_DEFAULT_REGION", None)

    if original_key is not None:
        os.environ["AWS_ACCESS_KEY_ID"] = original_key
    if original_secret is not None:
        os.environ["AWS_SECRET_ACCESS_KEY"] = original_secret
    if original_token is not None:
        os.environ["AWS_SECURITY_TOKEN"] = original_token
    if original_session is not None:
        os.environ["AWS_SESSION_TOKEN"] = original_session
    if original_region is not None:
        os.environ["AWS_DEFAULT_REGION"] = original_region


@pytest.fixture
def s3_client(aws_credentials) -> Generator[boto3.client, None, None]:
    """Provide mocked S3 client."""
    with mock_aws():
        yield boto3.client("s3", region_name="us-east-1")


@pytest.fixture
def test_bucket(s3_client) -> str:
    """Create a test bucket."""
    bucket_name = "test-bucket-123"
    s3_client.create_bucket(Bucket=bucket_name)
    return bucket_name


@pytest.fixture
def secure_bucket(s3_client) -> str:
    """Create a secure bucket with all protections enabled."""
    bucket_name = "secure-bucket-456"

    s3_client.create_bucket(Bucket=bucket_name)
    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3_client.put_bucket_encryption(
        Bucket=bucket_name,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
            ]
        },
    )
    s3_client.put_bucket_versioning(
        Bucket=bucket_name, VersioningConfiguration={"Status": "Enabled"}
    )

    return bucket_name


@pytest.fixture
def insecure_bucket(s3_client) -> str:
    """Create an insecure bucket with default (open) settings."""
    bucket_name = "insecure-bucket-789"
    s3_client.create_bucket(Bucket=bucket_name)
    return bucket_name