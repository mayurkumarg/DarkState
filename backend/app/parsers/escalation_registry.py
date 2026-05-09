# ── Escalation Method Registry ───────────────────────────────────────────────
# Lookup table: method_id → method metadata
#
# effort_score: how hard is it for an attacker to execute this method?
#   1 = trivial  (one API call, no waiting)
#   2 = easy     (one or two IAM API calls)
#   3 = moderate (create a cloud resource, invoke it)
#   4 = involved (multi-step, some waiting or SSH required)
#   5 = complex  (launch infra, wait for provisioning, exfiltrate)
#
# CAN_ASSUME edges (normal sts:AssumeRole) always carry effort_score = 1.
#
# Source: Rhino Security Labs — AWS IAM Privilege Escalation Methods

ESCALATION_REGISTRY = {
    1: {
        "name": "Create new policy version",
        "permissions": ["iam:CreatePolicyVersion"],
        "severity": "CRITICAL",
        "effort_score": 2,
        "aws_fix": "aws iam delete-policy-version --policy-arn <policy-arn> --version-id <old-version-id>  # revoke iam:CreatePolicyVersion from the role's policy",
    },
    2: {
        "name": "Set default policy version to existing version",
        "permissions": ["iam:SetDefaultPolicyVersion"],
        "severity": "HIGH",
        "effort_score": 2,
        "aws_fix": "aws iam delete-old-policy-versions  # remove iam:SetDefaultPolicyVersion from the role's policy",
    },
    3: {
        "name": "Create EC2 instance with existing instance profile",
        "permissions": ["iam:PassRole", "ec2:RunInstances"],
        "severity": "CRITICAL",
        "effort_score": 5,
        "aws_fix": "aws iam detach-role-policy --role-name <role> --policy-arn <policy>  # remove iam:PassRole or ec2:RunInstances",
    },
    4: {
        "name": "Create new user access key",
        "permissions": ["iam:CreateAccessKey"],
        "severity": "HIGH",
        "effort_score": 2,
        "aws_fix": "aws iam delete-access-key --access-key-id <key-id> --user-name <user>  # revoke iam:CreateAccessKey from the role's policy",
    },
    8: {
        "name": "Attach policy to group",
        "permissions": ["iam:AttachGroupPolicy"],
        "severity": "CRITICAL",
        "effort_score": 2,
        "aws_fix": "aws iam detach-group-policy --group-name <group> --policy-arn <policy>  # revoke iam:AttachGroupPolicy",
    },
    9: {
        "name": "Attach policy to role",
        "permissions": ["iam:AttachRolePolicy"],
        "severity": "CRITICAL",
        "effort_score": 2,
        "aws_fix": "aws iam detach-role-policy --role-name <role> --policy-arn <policy>  # revoke iam:AttachRolePolicy",
    },
    12: {
        "name": "Create/update inline policy for role",
        "permissions": ["iam:PutRolePolicy"],
        "severity": "CRITICAL",
        "effort_score": 2,
        "aws_fix": "aws iam delete-role-policy --role-name <role> --policy-name <inline-policy>  # revoke iam:PutRolePolicy",
    },
    15: {
        "name": "Pass role to new Lambda function and invoke it",
        "permissions": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
        "severity": "CRITICAL",
        "effort_score": 4,
        "aws_fix": "aws iam detach-role-policy --role-name <role> --policy-arn <policy>  # remove iam:PassRole or lambda:CreateFunction",
    },
    19: {
        "name": "Pass role to new Glue Development Endpoint",
        "permissions": ["iam:PassRole", "glue:CreateDevEndpoint"],
        "severity": "CRITICAL",
        "effort_score": 4,
        "aws_fix": "aws glue delete-dev-endpoint --endpoint-name <endpoint>  # revoke iam:PassRole or glue:CreateDevEndpoint",
    },
    21: {
        "name": "Pass role to CloudFormation stack",
        "permissions": ["iam:PassRole", "cloudformation:CreateStack"],
        "severity": "CRITICAL",
        "effort_score": 5,
        "aws_fix": "aws cloudformation delete-stack --stack-name <stack>  # revoke iam:PassRole or cloudformation:CreateStack",
    },
    24: {
        "name": "Pass role to new CodeStar project",
        "permissions": ["codestar:CreateProject", "iam:PassRole"],
        "severity": "CRITICAL",
        "effort_score": 3,
        "aws_fix": "aws codestar delete-project --id <project-id>  # revoke codestar:CreateProject or iam:PassRole",
    },
    27: {
        "name": "Pass role to new SageMaker Jupyter notebook",
        "permissions": ["iam:PassRole", "sagemaker:CreateNotebookInstance", "sagemaker:CreatePresignedNotebookInstanceUrl"],
        "severity": "HIGH",
        "effort_score": 4,
        "aws_fix": "aws sagemaker delete-notebook-instance --notebook-instance-name <name>  # revoke iam:PassRole or sagemaker:CreateNotebookInstance",
    },
}

# Effort score for a plain CAN_ASSUME (sts:AssumeRole) hop
CAN_ASSUME_EFFORT = 1


def get_method(method_id: int) -> dict:
    """Return metadata for a given escalation method_id, or an empty dict."""
    return ESCALATION_REGISTRY.get(method_id, {})
