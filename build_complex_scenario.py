"""
DarkState — Complex 100-Node Scenario Builder
==============================================
Builds a realistic enterprise AWS IAM attack graph with:
  - 12 Users
  - 62 Roles  (development, data, infra, security, escalation intermediate, admin)
  - 26 Resources (S3, Lambda, DynamoDB, Secrets Manager, EC2, SageMaker, Glue, CFN)
  ─────────────────────────────────────────────────────
  Total: 100 nodes

Attack paths are modelled on the 28 known IAM privilege escalation methods
from Rhino Security Labs.  Each escalation role is labelled with the method
it represents.  See ESCALATION_METHODS.md for full descriptions.

Usage:
    python build_complex_scenario.py

Requires the backend to be running at http://localhost:8000.
"""

import requests
import json

API = "http://localhost:8000"
SCENARIO_NAME = "EnterpriseAttack"


# ── 1. USERS (12) ─────────────────────────────────────────────────────────────

USERS = [
    "DevUser",           # developer with escalation path via PolicyManagerRole
    "DataScientist",     # data user with SageMaker escalation path
    "Contractor",        # external contractor with EC2 instance profile hijack path
    "MLEngineer",        # ML engineer with IAMPowerRole escalation
    "DBAdmin",           # DB admin with CodeStar escalation path
    "SecurityAuditor",   # auditor, low privilege — dead end intentionally
    "BackendDev",        # backend dev with Lambda escalation path
    "FrontendDev",       # frontend dev — lateral movement only
    "InternUser",        # intern with CloudFormation escalation path (longest chain)
    "PipelineUser",      # data pipeline user with inline policy escalation
    "AnalyticsUser",     # analytics user via IAMPowerRole
    "GlueUser",          # glue user with Glue dev endpoint escalation
]


# ── 2. ROLES (62) ─────────────────────────────────────────────────────────────

ROLES = [
    # Development (6)
    "DevRole",
    "SeniorDevRole",
    "LeadDevRole",
    "BackendDevRole",
    "FrontendDevRole",
    "FullStackRole",

    # Data & ML (5)
    "DataRole",
    "DataScienceRole",
    "MLRole",
    "MLEngineerRole",
    "AnalyticsRole",

    # Lambda execution (4)
    "LambdaBasicRole",
    "LambdaExecutionRole",
    "LambdaAdminRole",
    "LambdaS3Role",

    # EC2 instance profiles (3)
    "EC2InstanceProfileRole",
    "EC2AdminRole",
    "EC2ReadRole",

    # Glue (3)
    "GlueServiceRole",
    "GlueDevRole",
    "GlueAdminRole",

    # SageMaker (3)
    "SageMakerBasicRole",
    "SageMakerNotebookRole",
    "SageMakerAdminRole",

    # CloudFormation (3)
    "CFNReadRole",
    "CFNDeployRole",
    "CFNAdminRole",

    # Data Pipeline (2)
    "DataPipelineRole",
    "DataPipelineAdminRole",

    # CodeStar (2)
    "CodeStarRole",
    "CodeStarOwnerRole",

    # Security & Access (3)
    "SecurityAuditRole",
    "ReadOnlyRole",
    "PowerUserRole",

    # Database (3)
    "DBReadRole",
    "DBWriteRole",
    "DBAdminRole",

    # Cross-account (2)
    "CrossAccountRole",
    "ExternalAuditorRole",

    # S3 / Storage (3)
    "S3ReadRole",
    "S3WriteRole",
    "S3AdminRole",

    # Service roles (3)
    "SecretsManagerRole",
    "LoggingRole",
    "MonitoringRole",

    # ── Escalation Intermediate Roles (12) ────────────────────────────────────
    # Each maps directly to one of the 28 Rhino Security Labs escalation methods.

    "PolicyManagerRole",    # Method  1 — iam:CreatePolicyVersion → new policy with admin perms
    "IAMPowerRole",         # Method  9 — iam:AttachRolePolicy → attach AdministratorAccess
    "EC2DeployRole",        # Method  3 — iam:PassRole + ec2:RunInstances → instance profile hijack
    "LambdaDeployRole",     # Method 15 — iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction
    "GlueDeployRole",       # Method 19 — iam:PassRole + glue:CreateDevEndpoint → SSH into endpoint
    "CFNDeployerRole",      # Method 21 — iam:PassRole + cloudformation:CreateStack → deploy anything
    "PipelineDeployRole",   # Method 22 — iam:PassRole + datapipeline:CreatePipeline → scheduled exec
    "SageMakerDeployRole",  # Method 27 — iam:PassRole + sagemaker:CreateNotebookInstance
    "UserManagerRole",      # Method  4 — iam:CreateAccessKey → create keys for other users
    "GroupManagerRole",     # Method  8 — iam:AttachGroupPolicy → attach admin policy to group
    "InlineWriterRole",     # Method 12 — iam:PutRolePolicy → write arbitrary inline policy to role
    "CodeStarDeployRole",   # Method 24 — codestar:CreateProject + iam:PassRole

    # ── Admin Targets (3) ─────────────────────────────────────────────────────
    "AdminRole",            # Primary target for all attack paths
    "SuperAdminRole",       # Secondary admin — reached via CodeStar chain
    "RootEquivalentRole",   # Reached via cross-account chain (Method 2 SetDefaultPolicyVersion)

    # Miscellaneous (2)
    "ContractorRole",
    "InternRole",
]


# ── 3. RESOURCES (26) ─────────────────────────────────────────────────────────

RESOURCES = [
    # S3 Buckets (8)
    {"name": "prod-data-bucket",      "resource_type": "S3Bucket"},
    {"name": "ml-training-data",      "resource_type": "S3Bucket"},
    {"name": "customer-pii-bucket",   "resource_type": "S3Bucket"},
    {"name": "audit-logs-bucket",     "resource_type": "S3Bucket"},
    {"name": "deployment-artifacts",  "resource_type": "S3Bucket"},
    {"name": "backup-bucket",         "resource_type": "S3Bucket"},
    {"name": "analytics-bucket",      "resource_type": "S3Bucket"},
    {"name": "secrets-backup-bucket", "resource_type": "S3Bucket"},

    # Lambda Functions (4)
    {"name": "data-processor-lambda", "resource_type": "Lambda"},
    {"name": "auth-lambda",           "resource_type": "Lambda"},
    {"name": "admin-lambda",          "resource_type": "Lambda"},
    {"name": "report-generator-lambda","resource_type": "Lambda"},

    # DynamoDB Tables (3)
    {"name": "users-table",           "resource_type": "DynamoDB"},
    {"name": "sessions-table",        "resource_type": "DynamoDB"},
    {"name": "audit-table",           "resource_type": "DynamoDB"},

    # Secrets Manager (3)
    {"name": "db-credentials",        "resource_type": "SecretsManager"},
    {"name": "api-keys-secret",       "resource_type": "SecretsManager"},
    {"name": "admin-credentials",     "resource_type": "SecretsManager"},

    # EC2 Instances (3)
    {"name": "prod-server",           "resource_type": "EC2Instance"},
    {"name": "bastion-host",          "resource_type": "EC2Instance"},
    {"name": "build-server",          "resource_type": "EC2Instance"},

    # SageMaker Notebooks (2)
    {"name": "ml-notebook-prod",      "resource_type": "SageMakerNotebook"},
    {"name": "ml-notebook-dev",       "resource_type": "SageMakerNotebook"},

    # Glue Dev Endpoints (2)
    {"name": "etl-dev-endpoint",      "resource_type": "GlueEndpoint"},
    {"name": "data-catalog",          "resource_type": "GlueCatalog"},

    # CloudFormation Stacks (1)
    {"name": "infra-stack",           "resource_type": "CFNStack"},
]


# ── 4. RELATIONSHIPS ───────────────────────────────────────────────────────────
# CAN_ASSUME = role assumption / privilege escalation chain
# HAS_ACCESS  = role → resource (IAM policy grants access)

RELATIONSHIPS = [

    # ── Direct user → role assignments ────────────────────────────────────────
    {"from": "DevUser",        "to": "DevRole"},
    {"from": "DevUser",        "to": "SeniorDevRole"},
    {"from": "DataScientist",  "to": "DataRole"},
    {"from": "DataScientist",  "to": "DataScienceRole"},
    {"from": "Contractor",     "to": "ContractorRole"},
    {"from": "MLEngineer",     "to": "MLRole"},
    {"from": "MLEngineer",     "to": "MLEngineerRole"},
    {"from": "DBAdmin",        "to": "DBReadRole"},
    {"from": "DBAdmin",        "to": "DBWriteRole"},
    {"from": "SecurityAuditor","to": "SecurityAuditRole"},
    {"from": "SecurityAuditor","to": "ReadOnlyRole"},
    {"from": "BackendDev",     "to": "BackendDevRole"},
    {"from": "BackendDev",     "to": "DevRole"},
    {"from": "FrontendDev",    "to": "FrontendDevRole"},
    {"from": "FrontendDev",    "to": "ReadOnlyRole"},
    {"from": "InternUser",     "to": "InternRole"},
    {"from": "InternUser",     "to": "ReadOnlyRole"},
    {"from": "PipelineUser",   "to": "DataPipelineRole"},
    {"from": "AnalyticsUser",  "to": "AnalyticsRole"},
    {"from": "GlueUser",       "to": "GlueServiceRole"},
    {"from": "GlueUser",       "to": "DataRole"},

    # ── Attack Path 1: Policy Version Escalation (Method 1) ───────────────────
    # DevUser → DevRole → SeniorDevRole → LeadDevRole
    #        → PolicyManagerRole → AdminRole
    # Vector: PolicyManagerRole has iam:CreatePolicyVersion
    #         Creates new policy version granting AdministratorAccess
    {"from": "DevRole",           "to": "SeniorDevRole"},
    {"from": "SeniorDevRole",     "to": "LeadDevRole"},
    {"from": "LeadDevRole",       "to": "PolicyManagerRole"},
    {"from": "PolicyManagerRole", "to": "AdminRole",              "type": "CAN_ESCALATE", "method_id": 1},

    # ── Attack Path 2: EC2 Instance Profile Hijack (Method 3) ─────────────────
    # Contractor → ContractorRole → EC2ReadRole → EC2DeployRole
    #           → EC2InstanceProfileRole → EC2AdminRole → AdminRole
    # Vector: EC2DeployRole has iam:PassRole + ec2:RunInstances
    #         Launch EC2 with high-privilege instance profile → steal creds from metadata
    {"from": "ContractorRole",        "to": "EC2ReadRole"},
    {"from": "EC2ReadRole",           "to": "EC2DeployRole"},
    {"from": "EC2DeployRole",         "to": "EC2InstanceProfileRole", "type": "CAN_ESCALATE", "method_id": 3},
    {"from": "EC2InstanceProfileRole","to": "EC2AdminRole"},
    {"from": "EC2AdminRole",          "to": "AdminRole"},

    # ── Attack Path 3: Attach Role Policy Escalation (Method 9) ───────────────
    # AnalyticsUser → AnalyticsRole → MLRole → IAMPowerRole → AdminRole
    # MLEngineer → MLRole (already assigned) → IAMPowerRole → AdminRole
    # Vector: IAMPowerRole has iam:AttachRolePolicy
    #         Attaches AdministratorAccess to any role the attacker can assume
    {"from": "AnalyticsRole", "to": "MLRole"},
    {"from": "MLRole",        "to": "IAMPowerRole"},
    {"from": "IAMPowerRole",  "to": "AdminRole",                  "type": "CAN_ESCALATE", "method_id": 9},

    # ── Attack Path 4: Lambda Function Escalation (Method 15) ─────────────────
    # BackendDev → BackendDevRole → FullStackRole → LambdaBasicRole
    #           → LambdaExecutionRole → LambdaDeployRole → LambdaAdminRole → AdminRole
    # Vector: LambdaDeployRole has iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction
    #         Create Lambda with admin role attached, invoke it directly
    {"from": "BackendDevRole",    "to": "FullStackRole"},
    {"from": "FullStackRole",     "to": "LambdaBasicRole"},
    {"from": "LambdaBasicRole",   "to": "LambdaExecutionRole"},
    {"from": "LambdaExecutionRole","to": "LambdaDeployRole"},
    {"from": "LambdaDeployRole",  "to": "LambdaAdminRole",        "type": "CAN_ESCALATE", "method_id": 15},
    {"from": "LambdaAdminRole",   "to": "AdminRole"},

    # ── Attack Path 5: Glue Dev Endpoint Escalation (Method 19) ──────────────
    # GlueUser → GlueServiceRole → GlueDevRole → GlueDeployRole
    #         → GlueAdminRole → AdminRole
    # Vector: GlueDeployRole has iam:PassRole + glue:CreateDevEndpoint
    #         Create Glue endpoint with admin service role → SSH in → use AWS CLI
    {"from": "GlueServiceRole", "to": "GlueDevRole"},
    {"from": "GlueDevRole",     "to": "GlueDeployRole"},
    {"from": "GlueDeployRole",  "to": "GlueAdminRole",            "type": "CAN_ESCALATE", "method_id": 19},
    {"from": "GlueAdminRole",   "to": "AdminRole"},

    # ── Attack Path 6: CloudFormation Escalation (Method 21) ──────────────────
    # InternUser → InternRole → CFNReadRole → CFNDeployRole
    #           → CFNDeployerRole → CFNAdminRole → AdminRole
    # Vector: CFNDeployerRole has iam:PassRole + cloudformation:CreateStack
    #         Deploy a CFN stack with admin role that creates a backdoor
    {"from": "InternRole",     "to": "CFNReadRole"},
    {"from": "CFNReadRole",    "to": "CFNDeployRole"},
    {"from": "CFNDeployRole",  "to": "CFNDeployerRole"},
    {"from": "CFNDeployerRole","to": "CFNAdminRole",              "type": "CAN_ESCALATE", "method_id": 21},
    {"from": "CFNAdminRole",   "to": "AdminRole"},

    # ── Attack Path 7: Inline Policy Escalation (Method 12) ───────────────────
    # PipelineUser → DataPipelineRole → DataPipelineAdminRole
    #             → PipelineDeployRole → InlineWriterRole → AdminRole
    # Vector: InlineWriterRole has iam:PutRolePolicy
    #         Writes arbitrary inline policy to any role → full admin
    {"from": "DataPipelineRole",     "to": "DataPipelineAdminRole"},
    {"from": "DataPipelineAdminRole","to": "PipelineDeployRole"},
    {"from": "PipelineDeployRole",   "to": "InlineWriterRole"},
    {"from": "InlineWriterRole",     "to": "AdminRole",           "type": "CAN_ESCALATE", "method_id": 12},

    # ── Attack Path 8: SageMaker Notebook Escalation (Method 27) ──────────────
    # DataScientist → DataScienceRole → SageMakerBasicRole
    #              → SageMakerNotebookRole → SageMakerDeployRole
    #              → SageMakerAdminRole → AdminRole
    # Vector: SageMakerDeployRole has iam:PassRole + sagemaker:CreateNotebookInstance
    #         Create notebook with admin role → presigned URL → steal creds via Jupyter
    {"from": "DataScienceRole",      "to": "SageMakerBasicRole"},
    {"from": "SageMakerBasicRole",   "to": "SageMakerNotebookRole"},
    {"from": "SageMakerNotebookRole","to": "SageMakerDeployRole"},
    {"from": "SageMakerDeployRole",  "to": "SageMakerAdminRole",  "type": "CAN_ESCALATE", "method_id": 27},
    {"from": "SageMakerAdminRole",   "to": "AdminRole"},

    # ── Attack Path 9: CodeStar Project Escalation (Method 24) ────────────────
    # DBAdmin → DBWriteRole → DBAdminRole → CodeStarRole
    #        → CodeStarDeployRole → CodeStarOwnerRole → SuperAdminRole → AdminRole
    # Vector: CodeStarDeployRole has codestar:CreateProject + iam:PassRole
    #         Default CodeStar service role allows full admin escalation
    {"from": "DBAdmin",           "to": "DBAdminRole"},
    {"from": "DBWriteRole",       "to": "DBAdminRole"},
    {"from": "DBAdminRole",       "to": "CodeStarRole"},
    {"from": "CodeStarRole",      "to": "CodeStarDeployRole"},
    {"from": "CodeStarDeployRole","to": "CodeStarOwnerRole",      "type": "CAN_ESCALATE", "method_id": 24},
    {"from": "CodeStarOwnerRole", "to": "SuperAdminRole"},
    {"from": "SuperAdminRole",    "to": "AdminRole"},

    # ── Attack Path 10: User/Access Key Manager Escalation (Methods 4 & 8) ────
    # MLEngineer → MLEngineerRole → UserManagerRole → GroupManagerRole
    #           → PowerUserRole → AdminRole
    # Vector: UserManagerRole has iam:CreateAccessKey (Method 4)
    #         GroupManagerRole has iam:AttachGroupPolicy (Method 8)
    #         Create access key for admin user OR attach admin policy to own group
    {"from": "MLEngineerRole",  "to": "UserManagerRole"},
    {"from": "UserManagerRole", "to": "GroupManagerRole",         "type": "CAN_ESCALATE", "method_id": 4},
    {"from": "GroupManagerRole","to": "PowerUserRole",            "type": "CAN_ESCALATE", "method_id": 8},
    {"from": "PowerUserRole",   "to": "AdminRole"},

    # ── Attack Path 11: SetDefaultPolicyVersion + Cross-Account (Method 2) ────
    # SecurityAuditor → S3ReadRole → S3WriteRole → S3AdminRole
    #               → SecretsManagerRole → CrossAccountRole → RootEquivalentRole
    #               → AdminRole
    # Vector: S3AdminRole can set default policy version to historical admin version
    {"from": "SecurityAuditRole", "to": "S3ReadRole"},
    {"from": "S3ReadRole",        "to": "S3WriteRole"},
    {"from": "S3WriteRole",       "to": "S3AdminRole"},
    {"from": "S3AdminRole",       "to": "SecretsManagerRole",     "type": "CAN_ESCALATE", "method_id": 2},
    {"from": "SecretsManagerRole","to": "CrossAccountRole"},
    {"from": "CrossAccountRole",  "to": "RootEquivalentRole"},
    {"from": "RootEquivalentRole","to": "AdminRole"},

    # ── Lateral movement / supporting edges ───────────────────────────────────
    {"from": "FrontendDevRole",    "to": "LambdaS3Role"},
    {"from": "LambdaS3Role",       "to": "LambdaBasicRole"},
    {"from": "DataRole",           "to": "MLRole"},
    {"from": "MLRole",             "to": "MLEngineerRole"},
    {"from": "LoggingRole",        "to": "MonitoringRole"},
    {"from": "MonitoringRole",     "to": "ExternalAuditorRole"},
    {"from": "ExternalAuditorRole","to": "ReadOnlyRole"},
    {"from": "SecurityAuditRole",  "to": "LoggingRole"},
    {"from": "DBReadRole",         "to": "DBWriteRole"},
    {"from": "LambdaAdminRole",    "to": "LambdaS3Role"},

    # ── HAS_ACCESS: Roles → Resources ─────────────────────────────────────────

    # Admin roles → sensitive resources
    {"from": "AdminRole",          "to": "customer-pii-bucket",   "type": "HAS_ACCESS"},
    {"from": "AdminRole",          "to": "admin-credentials",     "type": "HAS_ACCESS"},
    {"from": "AdminRole",          "to": "audit-table",           "type": "HAS_ACCESS"},
    {"from": "AdminRole",          "to": "admin-lambda",          "type": "HAS_ACCESS"},
    {"from": "AdminRole",          "to": "auth-lambda",           "type": "HAS_ACCESS"},
    {"from": "SuperAdminRole",     "to": "admin-credentials",     "type": "HAS_ACCESS"},
    {"from": "SuperAdminRole",     "to": "customer-pii-bucket",   "type": "HAS_ACCESS"},
    {"from": "RootEquivalentRole", "to": "customer-pii-bucket",   "type": "HAS_ACCESS"},
    {"from": "RootEquivalentRole", "to": "admin-credentials",     "type": "HAS_ACCESS"},
    {"from": "RootEquivalentRole", "to": "secrets-backup-bucket", "type": "HAS_ACCESS"},

    # Lambda roles → Lambda resources
    {"from": "LambdaAdminRole",    "to": "admin-lambda",          "type": "HAS_ACCESS"},
    {"from": "LambdaAdminRole",    "to": "data-processor-lambda", "type": "HAS_ACCESS"},
    {"from": "LambdaExecutionRole","to": "report-generator-lambda","type": "HAS_ACCESS"},
    {"from": "LambdaS3Role",       "to": "ml-training-data",      "type": "HAS_ACCESS"},
    {"from": "LambdaS3Role",       "to": "analytics-bucket",      "type": "HAS_ACCESS"},
    {"from": "BackendDevRole",     "to": "data-processor-lambda", "type": "HAS_ACCESS"},
    {"from": "BackendDevRole",     "to": "auth-lambda",           "type": "HAS_ACCESS"},
    {"from": "PipelineDeployRole", "to": "report-generator-lambda","type": "HAS_ACCESS"},

    # EC2 roles → EC2 resources
    {"from": "EC2AdminRole",          "to": "prod-server",   "type": "HAS_ACCESS"},
    {"from": "EC2AdminRole",          "to": "bastion-host",  "type": "HAS_ACCESS"},
    {"from": "EC2InstanceProfileRole","to": "build-server",  "type": "HAS_ACCESS"},

    # Glue roles → Glue resources
    {"from": "GlueAdminRole",  "to": "etl-dev-endpoint", "type": "HAS_ACCESS"},
    {"from": "GlueAdminRole",  "to": "data-catalog",     "type": "HAS_ACCESS"},
    {"from": "GlueServiceRole","to": "data-catalog",     "type": "HAS_ACCESS"},

    # SageMaker roles → notebook resources
    {"from": "SageMakerAdminRole",   "to": "ml-notebook-prod", "type": "HAS_ACCESS"},
    {"from": "SageMakerAdminRole",   "to": "ml-notebook-dev",  "type": "HAS_ACCESS"},
    {"from": "SageMakerNotebookRole","to": "ml-notebook-dev",  "type": "HAS_ACCESS"},

    # CloudFormation roles → stacks
    {"from": "CFNAdminRole",    "to": "infra-stack", "type": "HAS_ACCESS"},
    {"from": "CFNDeployRole",   "to": "infra-stack", "type": "HAS_ACCESS"},

    # Database roles → data resources
    {"from": "DBAdminRole", "to": "db-credentials", "type": "HAS_ACCESS"},
    {"from": "DBAdminRole", "to": "users-table",    "type": "HAS_ACCESS"},
    {"from": "DBAdminRole", "to": "sessions-table", "type": "HAS_ACCESS"},
    {"from": "DBWriteRole", "to": "users-table",    "type": "HAS_ACCESS"},
    {"from": "DBReadRole",  "to": "audit-table",    "type": "HAS_ACCESS"},
    {"from": "DataPipelineRole", "to": "users-table", "type": "HAS_ACCESS"},

    # Secrets
    {"from": "SecretsManagerRole","to": "db-credentials",  "type": "HAS_ACCESS"},
    {"from": "SecretsManagerRole","to": "api-keys-secret",  "type": "HAS_ACCESS"},
    {"from": "CrossAccountRole",  "to": "secrets-backup-bucket", "type": "HAS_ACCESS"},

    # S3 roles → S3 resources
    {"from": "S3AdminRole", "to": "prod-data-bucket",     "type": "HAS_ACCESS"},
    {"from": "S3AdminRole", "to": "customer-pii-bucket",  "type": "HAS_ACCESS"},
    {"from": "S3AdminRole", "to": "audit-logs-bucket",    "type": "HAS_ACCESS"},
    {"from": "S3AdminRole", "to": "secrets-backup-bucket","type": "HAS_ACCESS"},
    {"from": "S3WriteRole", "to": "prod-data-bucket",     "type": "HAS_ACCESS"},
    {"from": "S3WriteRole", "to": "deployment-artifacts", "type": "HAS_ACCESS"},
    {"from": "S3ReadRole",  "to": "backup-bucket",        "type": "HAS_ACCESS"},
    {"from": "S3ReadRole",  "to": "analytics-bucket",     "type": "HAS_ACCESS"},

    # Data / ML
    {"from": "DataScienceRole","to": "ml-training-data",  "type": "HAS_ACCESS"},
    {"from": "AnalyticsRole",  "to": "analytics-bucket",  "type": "HAS_ACCESS"},
    {"from": "LoggingRole",    "to": "audit-logs-bucket", "type": "HAS_ACCESS"},
    {"from": "MonitoringRole", "to": "audit-table",       "type": "HAS_ACCESS"},
]


# ── Build payload ──────────────────────────────────────────────────────────────

def build_payload():
    nodes = []

    for u in USERS:
        nodes.append({"type": "User", "name": u})

    for r in ROLES:
        nodes.append({"type": "Role", "name": r})

    for res in RESOURCES:
        nodes.append({
            "type": "Resource",
            "name": res["name"],
            "resource_type": res["resource_type"],
        })

    return {
        "scenario_name": SCENARIO_NAME,
        "nodes": nodes,
        "relationships": RELATIONSHIPS,
    }


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    payload = build_payload()

    node_count = len(payload["nodes"])
    rel_count  = len(payload["relationships"])

    user_count     = sum(1 for n in payload["nodes"] if n["type"] == "User")
    role_count     = sum(1 for n in payload["nodes"] if n["type"] == "Role")
    resource_count = sum(1 for n in payload["nodes"] if n["type"] == "Resource")

    can_assume_count   = sum(1 for r in RELATIONSHIPS if r.get("type", "CAN_ASSUME") == "CAN_ASSUME")
    can_escalate_count = sum(1 for r in RELATIONSHIPS if r.get("type") == "CAN_ESCALATE")
    has_access_count   = sum(1 for r in RELATIONSHIPS if r.get("type") == "HAS_ACCESS")

    print("=" * 60)
    print(f"  DarkState — Building scenario: {SCENARIO_NAME}")
    print("=" * 60)
    print(f"  Nodes        : {node_count}")
    print(f"    Users      : {user_count}")
    print(f"    Roles      : {role_count}")
    print(f"    Resources  : {resource_count}")
    print(f"  Relationships : {rel_count}")
    print(f"    CAN_ASSUME  : {can_assume_count}")
    print(f"    CAN_ESCALATE: {can_escalate_count}")
    print(f"    HAS_ACCESS  : {has_access_count}")
    print("=" * 60)
    print()

    print("  Attack paths embedded:")
    print("    Path 1  — Policy Version Escalation     (Method  1) DevUser → ... → AdminRole")
    print("    Path 2  — EC2 Instance Profile Hijack   (Method  3) Contractor → ... → AdminRole")
    print("    Path 3  — Attach Role Policy            (Method  9) AnalyticsUser → ... → AdminRole")
    print("    Path 4  — Lambda Function Escalation    (Method 15) BackendDev → ... → AdminRole")
    print("    Path 5  — Glue Dev Endpoint             (Method 19) GlueUser → ... → AdminRole")
    print("    Path 6  — CloudFormation Stack          (Method 21) InternUser → ... → AdminRole")
    print("    Path 7  — Inline Policy Write           (Method 12) PipelineUser → ... → AdminRole")
    print("    Path 8  — SageMaker Notebook            (Method 27) DataScientist → ... → AdminRole")
    print("    Path 9  — CodeStar Project              (Method 24) DBAdmin → ... → AdminRole")
    print("    Path 10 — Access Key / Group Policy     (Methods 4+8) MLEngineer → ... → AdminRole")
    print("    Path 11 — SetDefaultPolicyVersion       (Method  2) SecurityAuditor → ... → AdminRole")
    print()

    try:
        resp = requests.post(
            f"{API}/scenario/build",
            json=payload,
            timeout=30
        )
        resp.raise_for_status()
        print(f"  Result : {resp.json()}")
        print()
        print("  Done. Test your scenario:")
        print(f"    GET  {API}/attack-path/DevUser")
        print(f"    GET  {API}/attack-path/InternUser")
        print(f"    GET  {API}/attack-path/Contractor")
        print(f"    GET  {API}/blast-radius/DevUser")
        print(f"    GET  {API}/blast-radius/InternUser")
        print(f"    GET  {API}/minimum-cut?target=AdminRole")
        print(f"    POST {API}/simulate   {{\"add_relationship\": {{\"from\": \"InternUser\", \"to\": \"AdminRole\"}}}}")

    except requests.exceptions.ConnectionError:
        print("  ERROR: Cannot connect to backend at http://localhost:8000")
        print("  Make sure the backend is running: cd backend && uvicorn app.main:app --reload")
    except requests.exceptions.HTTPError as e:
        print(f"  HTTP ERROR: {e}")
        print(f"  Response: {resp.text}")


if __name__ == "__main__":
    main()
