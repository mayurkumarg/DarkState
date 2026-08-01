"""
The DarkState demo IAM lab, as data.

This is a deliberately vulnerable AWS account. It is realistic in shape — the
misconfigurations here are the ones that actually appear in production accounts
— but small enough to reason about by hand, which makes it useful for
demonstrating and verifying the analysis engine.

Keeping it declarative means the same definition drives LocalStack seeding
(scripts/seed_localstack.py) and teardown (scripts/reset_localstack.py), so the
two can never drift apart.

What the graph should reveal once collected:

  1. Escalation via policy versioning
     DevUser -> DevRole -> SupportRole, which holds iam:CreatePolicyVersion and
     can therefore rewrite any managed policy into administrator access.

  2. Escalation via PassRole
     Contractor -> BuildRole, which can pass EC2InstanceRole to a new instance
     and read its credentials.

  3. Escalation via policy attachment
     CIUser -> DeployRole, which holds iam:AttachRolePolicy and can attach
     AdministratorAccess to a role it already controls.

  4. A trust cycle
     AnalyticsRole and DataRole trust each other, so compromising either yields
     both.

  5. A shadow admin
     BuildRole is named like a build system but is structurally administrative.

  6. A control identity
     AuditorUser reaches only ReadOnlyRole and should score near zero.
"""

TRUST_ANY_PRINCIPAL = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}
    ],
}


def trust(*principal_arns: str) -> dict:
    """Build a trust policy that permits the named principals to assume a role."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": list(principal_arns)},
                "Action": "sts:AssumeRole",
            }
        ],
    }


def policy(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(actions, resources="*") -> dict:
    return {
        "Effect": "Allow",
        "Action": actions if isinstance(actions, list) else [actions],
        "Resource": resources,
    }


# Placeholder account id — LocalStack rewrites ARNs to its own account, and the
# collector resolves principals by name, so the value only needs to be
# well-formed.
ACCOUNT = "000000000000"


def user_arn(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:user/{name}"


def role_arn(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:role/{name}"


# ── Identities ────────────────────────────────────────────────────────────────

# `console` gives the user a sign-in password with no MFA device, which is what
# the authentication rules look for. `access_keys` creates that many programmatic
# keys — two of them is itself a finding.
USERS = [
    {"name": "DevUser", "groups": ["Developers"], "console": True, "access_keys": 1},
    {"name": "Contractor", "groups": [], "console": True, "access_keys": 1},
    {"name": "CIUser", "groups": [], "console": False, "access_keys": 1},
    {"name": "DataScientist", "groups": ["Analysts"], "console": False, "access_keys": 2},
    {"name": "AuditorUser", "groups": [], "console": False, "access_keys": 0},
]

GROUPS = [
    {
        "name": "Developers",
        "policies": {
            # Group-inherited permissions are the most commonly missed source of
            # effective privilege; the collector reads them explicitly.
            "DeveloperBaseline": policy(
                allow(["s3:GetObject", "s3:ListBucket"], "arn:aws:s3:::build-artifacts/*"),
                allow("sts:AssumeRole", role_arn("DevRole")),
            )
        },
    },
    {
        "name": "Analysts",
        "policies": {
            "AnalystBaseline": policy(
                allow(["s3:GetObject"], "arn:aws:s3:::analytics-data/*"),
                allow("sts:AssumeRole", role_arn("DataRole")),
            )
        },
    },
]

ROLES = [
    {
        "name": "DevRole",
        "trust": trust(user_arn("DevUser")),
        "policies": {
            "DevAccess": policy(
                allow(["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::build-artifacts/*"),
                allow("sts:AssumeRole", role_arn("SupportRole")),
            )
        },
    },
    {
        "name": "SupportRole",
        "trust": trust(role_arn("DevRole")),
        "policies": {
            # Escalation 1: rewrite any managed policy into administrator access.
            "SupportPolicyManagement": policy(
                allow(["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"]),
                allow(["s3:GetObject"], "arn:aws:s3:::customer-pii/*"),
            )
        },
    },
    {
        "name": "BuildRole",
        "trust": trust(user_arn("Contractor")),
        "policies": {
            # Escalation 2: pass a privileged role to a new compute resource and
            # read its credentials from the instance metadata service.
            "BuildPipeline": policy(
                allow(["iam:PassRole"], role_arn("EC2InstanceRole")),
                allow(["ec2:RunInstances", "ec2:DescribeInstances"]),
                allow(["lambda:CreateFunction", "lambda:InvokeFunction"]),
                allow(["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::deployment-artifacts/*"),
            )
        },
    },
    {
        "name": "EC2InstanceRole",
        "trust": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "ec2.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ],
        },
        "policies": {
            "InstanceAccess": policy(
                allow(["s3:*"], "arn:aws:s3:::customer-pii/*"),
                allow(["secretsmanager:GetSecretValue"], "arn:aws:secretsmanager:us-east-1:*:secret:db-credentials*"),
                allow("sts:AssumeRole", role_arn("AdminRole")),
            )
        },
    },
    {
        "name": "DeployRole",
        "trust": trust(user_arn("CIUser")),
        "policies": {
            # Escalation 3: attach AdministratorAccess to a controlled role.
            "DeployAutomation": policy(
                allow(["iam:AttachRolePolicy", "iam:PutRolePolicy"]),
                allow(["cloudformation:CreateStack", "cloudformation:UpdateStack"]),
            )
        },
    },
    {
        "name": "DataRole",
        "trust": trust(user_arn("DataScientist"), role_arn("AnalyticsRole")),
        "policies": {
            "DataAccess": policy(
                allow(["s3:GetObject"], "arn:aws:s3:::analytics-data/*"),
                allow("sts:AssumeRole", role_arn("AnalyticsRole")),
            )
        },
    },
    {
        "name": "AnalyticsRole",
        # Trust cycle: AnalyticsRole and DataRole each trust the other.
        "trust": trust(role_arn("DataRole")),
        "policies": {
            "AnalyticsAccess": policy(
                allow(["s3:GetObject", "s3:ListBucket"], "arn:aws:s3:::analytics-data/*"),
                allow(["dynamodb:Query", "dynamodb:Scan"], "arn:aws:dynamodb:us-east-1:*:table/events"),
                allow("sts:AssumeRole", role_arn("DataRole")),
            )
        },
    },
    {
        "name": "ReadOnlyRole",
        "trust": trust(user_arn("AuditorUser")),
        "policies": {
            "ReadOnly": policy(
                allow(["s3:GetObject", "s3:ListBucket", "iam:Get*", "iam:List*"])
            )
        },
    },
    {
        "name": "AdminRole",
        "trust": trust(role_arn("EC2InstanceRole")),
        "policies": {
            "FullAdmin": policy(allow("*")),
        },
    },
    {
        # Finding 7: a trust policy left open to every AWS principal on earth.
        # Role ARNs are guessable and routinely enumerated, so whatever this
        # role holds is effectively public.
        "name": "LegacyIntegrationRole",
        "trust": TRUST_ANY_PRINCIPAL,
        "policies": {
            "LegacyAccess": policy(
                allow(["s3:GetObject", "s3:ListBucket"], "arn:aws:s3:::customer-pii/*"),
                allow(["secretsmanager:GetSecretValue"],
                      "arn:aws:secretsmanager:us-east-1:*:secret:api-keys*"),
            )
        },
    },
    {
        # Finding 8: trust extended to an account you do not control, with no
        # ExternalId condition to prevent the confused-deputy pattern.
        "name": "PartnerAuditRole",
        "trust": trust("arn:aws:iam::999988887777:root"),
        "policies": {
            "PartnerReadOnly": policy(
                allow(["s3:GetObject"], "arn:aws:s3:::audit-logs/*"),
                allow(["iam:Get*", "iam:List*"]),
            )
        },
    },
]

#: Buckets referenced by the policies above. Created so the lab is coherent if
#: someone inspects LocalStack directly; the graph derives resources from the
#: policy ARNs regardless.
BUCKETS = [
    "build-artifacts",
    "deployment-artifacts",
    "analytics-data",
    "customer-pii",
    "audit-logs",
]

SCENARIO_NAME = "LocalStackLab"
