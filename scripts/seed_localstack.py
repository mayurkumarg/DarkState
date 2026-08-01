#!/usr/bin/env python3
"""
Provision the DarkState demo IAM lab into LocalStack.

    python scripts/seed_localstack.py            # create everything
    python scripts/seed_localstack.py --reset    # tear down first, then create
    python scripts/seed_localstack.py --verify   # report what exists, change nothing

Idempotent: re-running it updates existing entities rather than failing, so it
is safe to call from a Makefile target or a container entrypoint.

The lab itself is defined in scripts/lab_definition.py.
"""

import argparse
import json
import os
import sys
import time

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, EndpointConnectionError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lab_definition import BUCKETS, GROUPS, ROLES, SCENARIO_NAME, USERS  # noqa: E402

LOCALSTACK_URL = os.getenv("LOCALSTACK_URL", "http://localhost:4566")
REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")

_CONFIG = Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 2})


def client(service: str):
    return boto3.client(
        service,
        endpoint_url=LOCALSTACK_URL,
        aws_access_key_id="test",
        aws_secret_access_key="test",
        region_name=REGION,
        config=_CONFIG,
    )


# ── Output helpers ────────────────────────────────────────────────────────────

def ok(message: str) -> None:
    print(f"  [ok]      {message}")


def skip(message: str) -> None:
    print(f"  [exists]  {message}")


def fail(message: str) -> None:
    print(f"  [error]   {message}")


def section(title: str) -> None:
    print(f"\n{title}")
    print("-" * len(title))


# ── Connectivity ──────────────────────────────────────────────────────────────

def wait_for_localstack(timeout: int = 60) -> bool:
    """Block until LocalStack's IAM endpoint answers, or the timeout expires."""
    iam = client("iam")
    deadline = time.time() + timeout

    while time.time() < deadline:
        try:
            iam.list_users(MaxItems=1)
            return True
        except EndpointConnectionError:
            time.sleep(2)
        except ClientError:
            # Any structured response means the endpoint is up.
            return True

    return False


# ── Teardown ──────────────────────────────────────────────────────────────────

def reset() -> None:
    """
    Remove every entity this lab creates.

    IAM refuses to delete an entity that still has attachments, so the order
    matters: detach and delete inline policies first, then memberships, then
    the principals themselves.
    """
    iam = client("iam")
    section("Removing existing lab entities")

    for user in USERS:
        name = user["name"]
        try:
            for policy_name in iam.list_user_policies(UserName=name).get("PolicyNames", []):
                iam.delete_user_policy(UserName=name, PolicyName=policy_name)
            for attached in iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", []):
                iam.detach_user_policy(UserName=name, PolicyArn=attached["PolicyArn"])
            for group in iam.list_groups_for_user(UserName=name).get("Groups", []):
                iam.remove_user_from_group(UserName=name, GroupName=group["GroupName"])

            # IAM refuses to delete a user that still holds credentials.
            for key in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
                iam.delete_access_key(UserName=name, AccessKeyId=key["AccessKeyId"])
            try:
                iam.delete_login_profile(UserName=name)
            except ClientError:
                pass

            iam.delete_user(UserName=name)
            ok(f"user {name}")
        except ClientError:
            pass

    for group in GROUPS:
        name = group["name"]
        try:
            for policy_name in iam.list_group_policies(GroupName=name).get("PolicyNames", []):
                iam.delete_group_policy(GroupName=name, PolicyName=policy_name)
            iam.delete_group(GroupName=name)
            ok(f"group {name}")
        except ClientError:
            pass

    for role in ROLES:
        name = role["name"]
        try:
            for policy_name in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
                iam.delete_role_policy(RoleName=name, PolicyName=policy_name)
            for attached in iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []):
                iam.detach_role_policy(RoleName=name, PolicyArn=attached["PolicyArn"])
            iam.delete_role(RoleName=name)
            ok(f"role {name}")
        except ClientError:
            pass


# ── Provisioning ──────────────────────────────────────────────────────────────

def create_users(iam) -> None:
    section("Creating IAM users")
    for user in USERS:
        name = user["name"]
        try:
            iam.create_user(UserName=name)
            ok(f"user {name}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityAlreadyExists":
                skip(f"user {name}")
            else:
                fail(f"user {name}: {exc}")


def create_groups(iam) -> None:
    section("Creating IAM groups")
    for group in GROUPS:
        name = group["name"]
        try:
            iam.create_group(GroupName=name)
            ok(f"group {name}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityAlreadyExists":
                skip(f"group {name}")
            else:
                fail(f"group {name}: {exc}")
                continue

        for policy_name, document in group["policies"].items():
            try:
                iam.put_group_policy(
                    GroupName=name,
                    PolicyName=policy_name,
                    PolicyDocument=json.dumps(document),
                )
                ok(f"  policy {name}/{policy_name}")
            except ClientError as exc:
                fail(f"  policy {name}/{policy_name}: {exc}")


def add_memberships(iam) -> None:
    section("Adding group memberships")
    for user in USERS:
        for group_name in user["groups"]:
            try:
                iam.add_user_to_group(UserName=user["name"], GroupName=group_name)
                ok(f"{user['name']} -> {group_name}")
            except ClientError as exc:
                fail(f"{user['name']} -> {group_name}: {exc}")


def create_credentials(iam) -> None:
    """
    Give users console passwords and access keys.

    Without these, the authentication and credential-hygiene detections have
    nothing to inspect and never fire, so the demo silently exercises only half
    the engine. Console users are created without MFA on purpose — that is the
    condition being demonstrated.
    """
    section("Creating console passwords and access keys")

    for user in USERS:
        name = user["name"]

        if user.get("console"):
            try:
                iam.create_login_profile(
                    UserName=name,
                    Password="DemoLabPassword123!",
                    PasswordResetRequired=False,
                )
                ok(f"console password for {name} (deliberately without MFA)")
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "EntityAlreadyExists":
                    skip(f"console password for {name}")
                else:
                    fail(f"console password for {name}: {exc}")

        wanted = user.get("access_keys", 0)
        if not wanted:
            continue

        try:
            existing = len(iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []))
        except ClientError:
            existing = 0

        for _ in range(max(0, wanted - existing)):
            try:
                key = iam.create_access_key(UserName=name)["AccessKey"]
                ok(f"access key for {name} ({key['AccessKeyId']})")
            except ClientError as exc:
                fail(f"access key for {name}: {exc}")


def set_password_policy(iam) -> None:
    """
    Set a deliberately weak account password policy.

    The benchmark wants 14 characters with reuse prevention; this sets 8 with
    none, so the corresponding CIS controls fail and the finding appears.
    """
    section("Setting the account password policy")
    try:
        iam.update_account_password_policy(
            MinimumPasswordLength=8,
            RequireSymbols=False,
            RequireNumbers=True,
            RequireUppercaseCharacters=False,
            RequireLowercaseCharacters=True,
        )
        ok("password policy set (deliberately below the CIS benchmark)")
    except ClientError as exc:
        fail(f"password policy: {exc}")


def create_roles(iam) -> None:
    section("Creating IAM roles and inline policies")
    for role in ROLES:
        name = role["name"]
        try:
            iam.create_role(
                RoleName=name,
                AssumeRolePolicyDocument=json.dumps(role["trust"]),
                Description=f"DarkState demo lab role: {name}",
            )
            ok(f"role {name}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityAlreadyExists":
                # Keep the trust policy current on re-runs.
                iam.update_assume_role_policy(
                    RoleName=name, PolicyDocument=json.dumps(role["trust"])
                )
                skip(f"role {name} (trust policy refreshed)")
            else:
                fail(f"role {name}: {exc}")
                continue

        for policy_name, document in role["policies"].items():
            try:
                iam.put_role_policy(
                    RoleName=name,
                    PolicyName=policy_name,
                    PolicyDocument=json.dumps(document),
                )
                ok(f"  policy {name}/{policy_name}")
            except ClientError as exc:
                fail(f"  policy {name}/{policy_name}: {exc}")


def create_buckets() -> None:
    """Create the S3 buckets the policies reference, so the lab is coherent."""
    section("Creating S3 buckets")
    s3 = client("s3")
    for bucket in BUCKETS:
        try:
            s3.create_bucket(Bucket=bucket)
            ok(f"bucket {bucket}")
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                skip(f"bucket {bucket}")
            else:
                fail(f"bucket {bucket}: {exc}")
        except EndpointConnectionError:
            fail("S3 is not enabled in this LocalStack instance — skipping buckets")
            return


# ── Verification ──────────────────────────────────────────────────────────────

def verify() -> int:
    """Report what the lab currently looks like. Returns a process exit code."""
    iam = client("iam")
    section("Verifying the lab")

    users = [u["UserName"] for u in iam.list_users().get("Users", [])]
    roles = [r["RoleName"] for r in iam.list_roles().get("Roles", [])]

    expected_users = {user["name"] for user in USERS}
    expected_roles = {role["name"] for role in ROLES}

    missing_users = expected_users - set(users)
    missing_roles = expected_roles - set(roles)

    print(f"  users: {len(users)} present, {len(missing_users)} missing")
    print(f"  roles: {len(roles)} present, {len(missing_roles)} missing")

    if missing_users:
        fail(f"missing users: {', '.join(sorted(missing_users))}")
    if missing_roles:
        fail(f"missing roles: {', '.join(sorted(missing_roles))}")

    if missing_users or missing_roles:
        print("\nRun without --verify to provision the lab.")
        return 1

    ok("the lab is fully provisioned")
    return 0


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(description="Provision the DarkState demo IAM lab.")
    parser.add_argument("--reset", action="store_true", help="delete existing entities first")
    parser.add_argument("--verify", action="store_true", help="report state without changing it")
    args = parser.parse_args()

    print(f"DarkState LocalStack lab  ->  {LOCALSTACK_URL}")

    if not wait_for_localstack():
        fail(f"LocalStack is not reachable at {LOCALSTACK_URL}")
        print("\nStart it with:  docker compose up -d localstack")
        return 1

    if args.verify:
        return verify()

    if args.reset:
        reset()

    iam = client("iam")
    create_users(iam)
    create_groups(iam)
    add_memberships(iam)
    create_credentials(iam)
    set_password_policy(iam)
    create_roles(iam)
    create_buckets()

    section("Done")
    print(f"  {len(USERS)} users, {len(GROUPS)} groups, {len(ROLES)} roles, {len(BUCKETS)} buckets")
    print("\nNext:")
    print("  1. Sign in to the UI at http://localhost:3000")
    print(f"  2. Run a collection — it lands in the '{SCENARIO_NAME}' scenario")
    print("  3. Open Attack Paths and start from DevUser")
    return 0


if __name__ == "__main__":
    sys.exit(main())
