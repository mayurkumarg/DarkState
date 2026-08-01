"""
ARN parsing.

Worth its own file because getting this wrong is invisible: a resource whose
name cannot be extracted is simply absent from the graph. No error is raised,
no warning is logged, and every downstream analysis quietly under-reports.

An earlier implementation split on "/" and took index 1, which is right for
`role/AdminRole` and wrong for `bucket/key` — so every S3 ARN carrying an
object path, the overwhelmingly common form in real policies, produced None and
the bucket vanished.
"""

import pytest

from app.services.cloud_collector import _account_from_arn, _name_from_arn, _resource_type


@pytest.mark.parametrize(
    ("arn", "expected"),
    [
        # S3 — the bucket is the resource; object keys are not modelled.
        ("arn:aws:s3:::build-artifacts/*", "build-artifacts"),
        ("arn:aws:s3:::customer-pii/data/2024/*", "customer-pii"),
        ("arn:aws:s3:::analytics-data", "analytics-data"),
        # IAM — an optional path sits between the type and the name.
        ("arn:aws:iam::123456789012:role/AdminRole", "AdminRole"),
        ("arn:aws:iam::123456789012:role/team/sub/DeployRole", "DeployRole"),
        ("arn:aws:iam::123456789012:user/DevUser", "DevUser"),
        # Secrets Manager — type:name, with a wildcard or random suffix.
        ("arn:aws:secretsmanager:us-east-1:123:secret:db-credentials*", "db-credentials"),
        ("arn:aws:secretsmanager:us-east-1:123:secret:api-key-AbCdEf", "api-key-AbCdEf"),
        # Lambda — may carry a trailing version or alias.
        ("arn:aws:lambda:us-east-1:123:function:auth-handler", "auth-handler"),
        ("arn:aws:lambda:us-east-1:123:function:auth-handler:PROD", "auth-handler"),
        # type/name services.
        ("arn:aws:dynamodb:us-east-1:123:table/events", "events"),
        ("arn:aws:kms:us-east-1:123:key/abcd-1234", "abcd-1234"),
        # Bare resource, no type prefix.
        ("arn:aws:sns:us-east-1:123:alerts-topic", "alerts-topic"),
        # Already a plain name.
        ("DevUser", "DevUser"),
        # Not resolvable.
        ("*", None),
        ("", None),
        (None, None),
        ("arn:aws:s3", None),
    ],
)
def test_name_extraction(arn, expected):
    assert _name_from_arn(arn) == expected


def test_s3_object_paths_collapse_to_one_bucket():
    """Every key in a bucket must map to the same node, not a node per key."""
    names = {
        _name_from_arn(f"arn:aws:s3:::reports/{path}")
        for path in ("*", "2024/*", "2024/q1/summary.csv", "")
    }
    assert names == {"reports"}


@pytest.mark.parametrize(
    ("arn", "expected"),
    [
        ("arn:aws:s3:::bucket/*", "S3Bucket"),
        ("arn:aws:lambda:us-east-1:123:function:f", "Lambda"),
        ("arn:aws:dynamodb:us-east-1:123:table/t", "DynamoDB"),
        ("arn:aws:secretsmanager:us-east-1:123:secret:s", "SecretsManager"),
        ("arn:aws:kms:us-east-1:123:key/k", "KMSKey"),
        ("arn:aws:sqs:us-east-1:123:queue", "Resource"),
    ],
)
def test_resource_type_inference(arn, expected):
    assert _resource_type(arn) == expected


@pytest.mark.parametrize(
    ("arn", "expected"),
    [
        ("arn:aws:iam::123456789012:role/Admin", "123456789012"),
        ("arn:aws:s3:::bucket", None),  # S3 ARNs carry no account id
        ("not-an-arn", None),
        (None, None),
    ],
)
def test_account_extraction(arn, expected):
    assert _account_from_arn(arn) == expected
