"""
deploy_enterprise_lab.py
========================
Deploys the EnterpriseAttack scenario as real IAM entities in your AWS account.

Creates:
  - 12 IAM Users (DevUser, DataScientist, Contractor, …)
  - 62 IAM Roles with trust policies wired to match the attack graph
  - Inline IAM policies on roles that carry escalation permissions
    (matching the 11 attack paths: CreatePolicyVersion, AttachRolePolicy, etc.)

After running this, go to DarkState Dashboard → "Collect from AWS"
and the full EnterpriseAttack graph will appear with real AWS ARNs.

Usage:
  python scripts/deploy_enterprise_lab.py --deploy     # create everything
  python scripts/deploy_enterprise_lab.py --teardown   # delete everything
  python scripts/deploy_enterprise_lab.py --status     # check what exists

AWS credentials are read from:
  1. --key-id / --secret flags
  2. Environment variables AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY
  3. ~/.aws/credentials

Required IAM permissions:
  iam:CreateUser, iam:CreateRole, iam:PutRolePolicy, iam:DeleteUser,
  iam:DeleteRole, iam:DeleteRolePolicy, iam:ListRolePolicies,
  iam:DetachRolePolicy, iam:ListAttachedRolePolicies,
  sts:GetCallerIdentity
"""

import argparse
import json
import sys
import time
import boto3
from botocore.exceptions import ClientError

# ── All users ──────────────────────────────────────────────────────────────────
USERS = [
    "DevUser", "DataScientist", "Contractor", "MLEngineer", "DBAdmin",
    "SecurityAuditor", "BackendDev", "FrontendDev", "InternUser",
    "PipelineUser", "AnalyticsUser", "GlueUser",
]

# ── All roles ──────────────────────────────────────────────────────────────────
ROLES = [
    "DevRole", "SeniorDevRole", "LeadDevRole",
    "BackendDevRole", "FrontendDevRole", "FullStackRole",
    "DataRole", "DataScienceRole", "MLRole",
    "MLEngineerRole", "AnalyticsRole",
    "LambdaBasicRole", "LambdaExecutionRole", "LambdaAdminRole", "LambdaS3Role",
    "EC2InstanceProfileRole", "EC2AdminRole", "EC2ReadRole",
    "GlueServiceRole", "GlueDevRole", "GlueAdminRole",
    "SageMakerBasicRole", "SageMakerNotebookRole", "SageMakerAdminRole",
    "CFNReadRole", "CFNDeployRole", "CFNAdminRole",
    "DataPipelineRole", "DataPipelineAdminRole",
    "CodeStarRole", "CodeStarOwnerRole",
    "SecurityAuditRole", "ReadOnlyRole", "PowerUserRole",
    "DBReadRole", "DBWriteRole", "DBAdminRole",
    "CrossAccountRole", "ExternalAuditorRole",
    "S3ReadRole", "S3WriteRole", "S3AdminRole",
    "SecretsManagerRole", "LoggingRole", "MonitoringRole",
    "PolicyManagerRole", "IAMPowerRole", "EC2DeployRole",
    "LambdaDeployRole", "GlueDeployRole", "CFNDeployerRole",
    "PipelineDeployRole", "SageMakerDeployRole", "UserManagerRole",
    "GroupManagerRole", "InlineWriterRole", "CodeStarDeployRole",
    "AdminRole", "SuperAdminRole", "RootEquivalentRole",
    "ContractorRole", "InternRole",
]

# ── Relationships (user→role and role→role CAN_ASSUME) ────────────────────────
RELATIONSHIPS = [
    # User → Role
    ("DevUser","DevRole"),("DevUser","SeniorDevRole"),
    ("DataScientist","DataRole"),("DataScientist","DataScienceRole"),
    ("Contractor","ContractorRole"),("MLEngineer","MLRole"),
    ("MLEngineer","MLEngineerRole"),("DBAdmin","DBReadRole"),
    ("DBAdmin","DBWriteRole"),("SecurityAuditor","SecurityAuditRole"),
    ("SecurityAuditor","ReadOnlyRole"),("BackendDev","BackendDevRole"),
    ("BackendDev","DevRole"),("FrontendDev","FrontendDevRole"),
    ("FrontendDev","ReadOnlyRole"),("InternUser","InternRole"),
    ("InternUser","ReadOnlyRole"),("PipelineUser","DataPipelineRole"),
    ("AnalyticsUser","AnalyticsRole"),("GlueUser","GlueServiceRole"),
    ("GlueUser","DataRole"),
    # Role → Role (attack paths + lateral)
    ("DevRole","SeniorDevRole"),("SeniorDevRole","LeadDevRole"),
    ("LeadDevRole","PolicyManagerRole"),("PolicyManagerRole","AdminRole"),
    ("ContractorRole","EC2ReadRole"),("EC2ReadRole","EC2DeployRole"),
    ("EC2DeployRole","EC2InstanceProfileRole"),("EC2InstanceProfileRole","EC2AdminRole"),
    ("EC2AdminRole","AdminRole"),
    ("AnalyticsRole","MLRole"),("MLRole","IAMPowerRole"),
    ("IAMPowerRole","AdminRole"),
    ("BackendDevRole","FullStackRole"),("FullStackRole","LambdaBasicRole"),
    ("LambdaBasicRole","LambdaExecutionRole"),("LambdaExecutionRole","LambdaDeployRole"),
    ("LambdaDeployRole","LambdaAdminRole"),("LambdaAdminRole","AdminRole"),
    ("GlueServiceRole","GlueDevRole"),("GlueDevRole","GlueDeployRole"),
    ("GlueDeployRole","GlueAdminRole"),("GlueAdminRole","AdminRole"),
    ("InternRole","CFNReadRole"),("CFNReadRole","CFNDeployRole"),
    ("CFNDeployRole","CFNDeployerRole"),("CFNDeployerRole","CFNAdminRole"),
    ("CFNAdminRole","AdminRole"),
    ("DataPipelineRole","DataPipelineAdminRole"),("DataPipelineAdminRole","PipelineDeployRole"),
    ("PipelineDeployRole","InlineWriterRole"),("InlineWriterRole","AdminRole"),
    ("DataScienceRole","SageMakerBasicRole"),("SageMakerBasicRole","SageMakerNotebookRole"),
    ("SageMakerNotebookRole","SageMakerDeployRole"),("SageMakerDeployRole","SageMakerAdminRole"),
    ("SageMakerAdminRole","AdminRole"),
    ("DBAdmin","DBAdminRole"),("DBWriteRole","DBAdminRole"),
    ("DBAdminRole","CodeStarRole"),("CodeStarRole","CodeStarDeployRole"),
    ("CodeStarDeployRole","CodeStarOwnerRole"),("CodeStarOwnerRole","SuperAdminRole"),
    ("SuperAdminRole","AdminRole"),
    ("MLEngineerRole","UserManagerRole"),("UserManagerRole","GroupManagerRole"),
    ("GroupManagerRole","PowerUserRole"),("PowerUserRole","AdminRole"),
    ("SecurityAuditRole","S3ReadRole"),("S3ReadRole","S3WriteRole"),
    ("S3WriteRole","S3AdminRole"),("S3AdminRole","SecretsManagerRole"),
    ("SecretsManagerRole","CrossAccountRole"),("CrossAccountRole","RootEquivalentRole"),
    ("RootEquivalentRole","AdminRole"),
    ("FrontendDevRole","LambdaS3Role"),("LambdaS3Role","LambdaBasicRole"),
    ("DataRole","MLRole"),("MLRole","MLEngineerRole"),
    ("LoggingRole","MonitoringRole"),("MonitoringRole","ExternalAuditorRole"),
    ("ExternalAuditorRole","ReadOnlyRole"),("SecurityAuditRole","LoggingRole"),
    ("DBReadRole","DBWriteRole"),("LambdaAdminRole","LambdaS3Role"),
]

# ── Escalation permissions per role (match the 11 attack paths) ───────────────
# These inline policies make the CAN_ESCALATE edges real in AWS
ESCALATION_POLICIES = {
    "PolicyManagerRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"], "Resource": "*"}]
        }
    },
    "EC2DeployRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["ec2:RunInstances", "iam:PassRole"], "Resource": "*"}]
        }
    },
    "IAMPowerRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["iam:AttachRolePolicy", "iam:AttachUserPolicy"], "Resource": "*"}]
        }
    },
    "LambdaDeployRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction", "iam:PassRole"], "Resource": "*"}]
        }
    },
    "GlueDeployRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["glue:CreateDevEndpoint", "iam:PassRole"], "Resource": "*"}]
        }
    },
    "CFNDeployerRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["cloudformation:CreateStack", "iam:PassRole"], "Resource": "*"}]
        }
    },
    "InlineWriterRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["iam:PutRolePolicy", "iam:PutUserPolicy"], "Resource": "*"}]
        }
    },
    "SageMakerDeployRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["sagemaker:CreateNotebookInstance", "iam:PassRole"], "Resource": "*"}]
        }
    },
    "CodeStarDeployRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["codestar:CreateProject", "iam:PassRole"], "Resource": "*"}]
        }
    },
    "UserManagerRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["iam:CreateAccessKey", "iam:UpdateAccessKey"], "Resource": "*"}]
        }
    },
    "GroupManagerRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["iam:AddUserToGroup", "iam:AttachGroupPolicy"], "Resource": "*"}]
        }
    },
    "S3AdminRole": {
        "name": "darkstate-escalation-policy",
        "doc": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["iam:SetDefaultPolicyVersion"], "Resource": "*"}]
        }
    },
}

TAG = [{"Key": "Project", "Value": "DarkState"}, {"Key": "Lab", "Value": "EnterpriseAttack"}]


def get_account_id(iam_client):
    sts = iam_client._endpoint.host  # not used directly
    session = boto3.Session(
        aws_access_key_id=iam_client.meta.config.signature_version and None,
    )
    return boto3.client("sts").get_caller_identity()["Account"]


def build_trust_policy(account_id, principals_for_role):
    """Build AssumeRolePolicyDocument for a role given its list of allowed principals."""
    statements = []
    users   = [p for p in principals_for_role if p in USERS]
    roles   = [p for p in principals_for_role if p in ROLES]
    # Always allow the account itself for usability
    principal_arns = []
    for u in users:
        principal_arns.append(f"arn:aws:iam::{account_id}:user/{u}")
    for r in roles:
        principal_arns.append(f"arn:aws:iam::{account_id}:role/{r}")

    if not principal_arns:
        # Fallback — allow account root (role still usable)
        principal_arns = [f"arn:aws:iam::{account_id}:root"]

    statements.append({
        "Effect": "Allow",
        "Principal": {"AWS": principal_arns},
        "Action": "sts:AssumeRole"
    })
    return {"Version": "2012-10-17", "Statement": statements}


def deploy(iam, account_id):
    # Build map: role → list of principals that can assume it
    role_principals = {r: [] for r in ROLES}
    for src, dst in RELATIONSHIPS:
        if dst in role_principals:
            role_principals[dst].append(src)

    created_users = []
    created_roles = []
    errors = []

    print("\n── Creating IAM Users ────────────────────────────────────")
    for user in USERS:
        try:
            iam.create_user(UserName=user, Tags=TAG)
            print(f"  ✓ Created user: {user}")
            created_users.append(user)
        except ClientError as e:
            if e.response["Error"]["Code"] == "EntityAlreadyExists":
                print(f"  · Already exists: {user}")
                created_users.append(user)
            else:
                print(f"  ✗ Failed {user}: {e}")
                errors.append(f"user/{user}: {e}")

    print("\n── Creating IAM Roles ────────────────────────────────────")
    for role in ROLES:
        trust = build_trust_policy(account_id, role_principals.get(role, []))
        max_retries = 6
        for attempt in range(max_retries):
            try:
                iam.create_role(
                    RoleName=role,
                    AssumeRolePolicyDocument=json.dumps(trust),
                    Description=f"DarkState EnterpriseAttack lab role: {role}",
                    Tags=TAG,
                )
                print(f"  ✓ Created role: {role}")
                created_roles.append(role)
                break
            except ClientError as e:
                if e.response["Error"]["Code"] == "EntityAlreadyExists":
                    # Update trust policy to ensure relationships are correct
                    for update_attempt in range(max_retries):
                        try:
                            iam.update_assume_role_policy(
                                RoleName=role,
                                PolicyDocument=json.dumps(trust)
                            )
                            print(f"  · Updated trust policy: {role}")
                            if role not in created_roles:
                                created_roles.append(role)
                            break
                        except ClientError as update_e:
                            if update_e.response["Error"]["Code"] == "MalformedPolicyDocument" and update_attempt < max_retries - 1:
                                time.sleep(5)
                            else:
                                print(f"  ✗ Failed updating trust policy {role}: {update_e}")
                                errors.append(f"role/{role}: {update_e}")
                                break
                    break
                elif e.response["Error"]["Code"] == "MalformedPolicyDocument" and attempt < max_retries - 1:
                    time.sleep(5)
                else:
                    print(f"  ✗ Failed {role}: {e}")
                    errors.append(f"role/{role}: {e}")
                    break

    print("\n── Attaching Escalation Policies ─────────────────────────")
    for role, policy_info in ESCALATION_POLICIES.items():
        if role not in created_roles:
            continue
        try:
            iam.put_role_policy(
                RoleName=role,
                PolicyName=policy_info["name"],
                PolicyDocument=json.dumps(policy_info["doc"]),
            )
            actions = policy_info["doc"]["Statement"][0]["Action"]
            print(f"  ✓ {role}  →  {actions}")
        except ClientError as e:
            print(f"  ✗ Policy on {role}: {e}")
            errors.append(f"policy/{role}: {e}")

    print(f"\n{'─'*55}")
    print(f"  Users created : {len(created_users)}/{len(USERS)}")
    print(f"  Roles created : {len(created_roles)}/{len(ROLES)}")
    print(f"  Escalation policies: {len(ESCALATION_POLICIES)}")
    if errors:
        print(f"  Errors        : {len(errors)}")
        for e in errors:
            print(f"    - {e}")
    print(f"{'─'*55}")
    print("\n✅ Done! Now go to DarkState Dashboard → 'Collect from AWS'")
    print("   Select your AWS account and click Collect.")
    print("   The EnterpriseAttack scenario will appear in the graph.\n")


def teardown(iam):
    print("\n── Deleting Escalation Policies ──────────────────────────")
    for role, policy_info in ESCALATION_POLICIES.items():
        try:
            iam.delete_role_policy(RoleName=role, PolicyName=policy_info["name"])
            print(f"  ✓ Deleted policy on: {role}")
        except ClientError:
            pass  # already gone

    print("\n── Deleting IAM Roles ────────────────────────────────────")
    for role in ROLES:
        # Detach all managed policies first
        try:
            attached = iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]
            for p in attached:
                iam.detach_role_policy(RoleName=role, PolicyArn=p["PolicyArn"])
            # Delete all inline policies
            inline = iam.list_role_policies(RoleName=role)["PolicyNames"]
            for p in inline:
                iam.delete_role_policy(RoleName=role, PolicyName=p)
            iam.delete_role(RoleName=role)
            print(f"  ✓ Deleted role: {role}")
        except ClientError as e:
            if e.response["Error"]["Code"] != "NoSuchEntity":
                print(f"  ✗ {role}: {e}")

    print("\n── Deleting IAM Users ────────────────────────────────────")
    for user in USERS:
        try:
            # Delete access keys first
            keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
            for k in keys:
                iam.delete_access_key(UserName=user, AccessKeyId=k["AccessKeyId"])
            iam.delete_user(UserName=user)
            print(f"  ✓ Deleted user: {user}")
        except ClientError as e:
            if e.response["Error"]["Code"] != "NoSuchEntity":
                print(f"  ✗ {user}: {e}")

    print("\n✅ Teardown complete. All EnterpriseAttack lab entities removed.\n")


def status(iam):
    print("\n── EnterpriseAttack Lab Status ───────────────────────────")
    existing_users = []
    existing_roles = []

    for user in USERS:
        try:
            iam.get_user(UserName=user)
            existing_users.append(user)
        except ClientError:
            pass

    for role in ROLES:
        try:
            iam.get_role(RoleName=role)
            existing_roles.append(role)
        except ClientError:
            pass

    print(f"  Users  : {len(existing_users)}/{len(USERS)} deployed")
    print(f"  Roles  : {len(existing_roles)}/{len(ROLES)} deployed")

    if existing_users or existing_roles:
        print("\n  Existing entities:")
        for u in existing_users:
            print(f"    👤 {u}")
        for r in existing_roles:
            print(f"    🔐 {r}")
    else:
        print("\n  Nothing deployed yet. Run with --deploy")
    print()


def main():
    parser = argparse.ArgumentParser(description="Deploy EnterpriseAttack IAM lab to AWS")
    group  = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--deploy",   action="store_true", help="Create all IAM entities")
    group.add_argument("--teardown", action="store_true", help="Delete all IAM entities")
    group.add_argument("--status",   action="store_true", help="Check what exists")
    parser.add_argument("--region",  default="us-east-1")
    parser.add_argument("--profile", help="AWS profile name from ~/.aws/credentials (e.g. clean-env-admin)")
    parser.add_argument("--key-id",  help="AWS Access Key ID (optional if using --profile)")
    parser.add_argument("--secret",  help="AWS Secret Access Key (optional if using --profile)")
    args = parser.parse_args()

    session_kwargs = {"region_name": args.region}
    if args.profile:
        session_kwargs["profile_name"] = args.profile
    session = boto3.Session(**session_kwargs)

    client_kwargs = {}
    if args.key_id:
        client_kwargs["aws_access_key_id"]     = args.key_id
        client_kwargs["aws_secret_access_key"] = args.secret

    try:
        sts = session.client("sts", **client_kwargs)
        identity = sts.get_caller_identity()
        account_id = identity["Account"]
        print(f"\n🔐 Connected to AWS Account: {account_id}")
        print(f"   Identity: {identity['Arn']}")
    except Exception as e:
        print(f"\n✗ Cannot connect to AWS: {e}")
        sys.exit(1)

    iam = session.client("iam", **client_kwargs)

    if args.deploy:
        print("\n⚠️  This will create 12 IAM users and 62 IAM roles in your AWS account.")
        print("   All entities are tagged with Project=DarkState for easy cleanup.")
        confirm = input("   Type 'yes' to continue: ").strip().lower()
        if confirm != "yes":
            print("Aborted.")
            sys.exit(0)
        deploy(iam, account_id)

    elif args.teardown:
        print("\n⚠️  This will DELETE all EnterpriseAttack users and roles from your AWS account.")
        confirm = input("   Type 'yes' to continue: ").strip().lower()
        if confirm != "yes":
            print("Aborted.")
            sys.exit(0)
        teardown(iam)

    elif args.status:
        status(iam)


if __name__ == "__main__":
    main()
