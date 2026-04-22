"""Tests for ACL security checks."""

import pytest
from scanner.checks import acl


def test_private_bucket_passes(s3_client, test_bucket):
    """Verify private bucket passes ACL check."""
    result = acl.check_public_acl(s3_client, test_bucket)
    assert result["status"] == "PASS"


def test_public_bucket_fails(s3_client):
    """Verify bucket with AllUsers access fails."""
    bucket_name = "public-bucket-test"
    s3_client.create_bucket(Bucket=bucket_name)
    s3_client.put_bucket_acl(
        Bucket=bucket_name,
        AccessControlPolicy={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                    },
                    "Permission": "READ",
                },
                {
                    "Grantee": {"Type": "Owner"},
                    "Permission": "FULL_CONTROL",
                },
            ],
            "Owner": {"ID": "test-owner"},
        },
    )

    result = acl.check_public_acl(s3_client, bucket_name)
    assert result["status"] == "FAIL"
    assert "AllUsers" in result["detail"]


def test_authenticated_users_fails(s3_client):
    """Verify bucket with AuthenticatedUsers access fails."""
    bucket_name = "authenticated-bucket-test"
    s3_client.create_bucket(Bucket=bucket_name)
    s3_client.put_bucket_acl(
        Bucket=bucket_name,
        AccessControlPolicy={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
                    },
                    "Permission": "READ",
                },
                {
                    "Grantee": {"Type": "Owner"},
                    "Permission": "FULL_CONTROL",
                },
            ],
            "Owner": {"ID": "test-owner"},
        },
    )

    result = acl.check_public_acl(s3_client, bucket_name)
    assert result["status"] == "FAIL"
    assert "AuthenticatedUsers" in result["detail"]