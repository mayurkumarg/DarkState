# DarkState — IAM Privilege Escalation Methods

All 28 known AWS IAM privilege escalation methods detected by DarkState's policy parser.
Methods are split into two detection categories: **single-permission** and **multi-permission combo**.

Source: Rhino Security Labs — AWS IAM Privilege Escalation Methods & Mitigations

---

## Detection Categories

| Category | How it works |
|---|---|
| **Single-permission** | Fires the moment a single dangerous action appears in a policy |
| **Multi-permission combo** | Fires only when ALL required actions appear together — novel detection |

---

## Single-Permission Escalations

These are confirmed escalation vectors the moment the action is present in any Allow statement.

---

### Method 1 — Create new policy version
**Permission required:** `iam:CreatePolicyVersion`
**Severity:** CRITICAL

Can create a new IAM policy version with fully custom permissions and automatically set it as the default using the `--set-as-default` flag (no `iam:SetDefaultPolicyVersion` needed). This grants the attacker full administrator access to the AWS account.

---

### Method 2 — Set default policy version to existing version
**Permission required:** `iam:SetDefaultPolicyVersion`
**Severity:** HIGH

Can switch the currently active policy version to any inactive historical version. If a previous version had broader permissions, this restores them — ranging from minor privilege gain to full administrator access depending on what old versions contain.

---

### Method 4 — Create new user access key
**Permission required:** `iam:CreateAccessKey`
**Severity:** HIGH

Can create an access key ID and secret access key for any other IAM user in the account (provided they have fewer than two key pairs). The attacker then has the full set of permissions belonging to that user.

---

### Method 5 — Create new login profile
**Permission required:** `iam:CreateLoginProfile`
**Severity:** HIGH

Can set a console password for any IAM user that does not already have a login profile configured. The attacker then logs into the AWS console as that user, gaining their full permissions.

---

### Method 6 — Update existing login profile
**Permission required:** `iam:UpdateLoginProfile`
**Severity:** HIGH

Can change the existing console password of any IAM user that already has a login profile. The attacker resets the password to one they control and takes over the account.

---

### Method 7 — Attach policy to user
**Permission required:** `iam:AttachUserPolicy`
**Severity:** CRITICAL

Can attach any AWS managed or customer-managed policy directly to a user — including `AdministratorAccess`. This gives the attacker (or any user they target) full administrator access to the AWS environment.

---

### Method 8 — Attach policy to group
**Permission required:** `iam:AttachGroupPolicy`
**Severity:** CRITICAL

Can attach any policy to an IAM group. If the attacker is a member of that group, they inherit the attached policy's permissions immediately — up to and including full administrator access.

---

### Method 9 — Attach policy to role
**Permission required:** `iam:AttachRolePolicy`
**Severity:** CRITICAL

Can attach any managed policy to any IAM role, including `AdministratorAccess`. If the attacker can assume that role (or any role in an escalation chain leading to it), they gain full administrator access.

---

### Method 10 — Create/update inline policy for user
**Permission required:** `iam:PutUserPolicy`
**Severity:** CRITICAL

Can write a fully arbitrary inline policy for any IAM user. Since the policy content is unrestricted, the attacker can grant any action on any resource — effectively giving any user full administrator privileges.

---

### Method 11 — Create/update inline policy for group
**Permission required:** `iam:PutGroupPolicy`
**Severity:** CRITICAL

Can write a fully arbitrary inline policy for any IAM group. If the attacker belongs to that group, they immediately inherit the new permissions — up to and including full administrator access.

---

### Method 12 — Create/update inline policy for role
**Permission required:** `iam:PutRolePolicy`
**Severity:** CRITICAL

Can write an arbitrary inline policy for any IAM role the attacker can assume. The policy can grant any action on any resource, giving the attacker full administrator access through the role.

---

### Method 13 — Add user to group
**Permission required:** `iam:AddUserToGroup`
**Severity:** HIGH

Can add any IAM user (including themselves) to any existing group in the account. The attacker inherits all permissions attached to that group, which can range from minimal access to full administrator access.

---

### Method 18 — Update existing Lambda function code
**Permission required:** `lambda:UpdateFunctionCode`
**Severity:** HIGH

Can replace the runtime code of any Lambda function that has an IAM execution role attached. The new code can call any AWS API as that role. Since existing Lambda functions are often invoked automatically, the attacker's code executes without needing to trigger it directly.

---

### Method 20 — Update existing Glue Dev Endpoint
**Permission required:** `glue:UpdateDevEndpoint`
**Severity:** HIGH

Can update the SSH public key associated with an existing Glue development endpoint. The attacker then SSH into the endpoint and uses the AWS CLI to make API calls under the attached IAM role's permissions.

---

### Method 23 — Create CodeStar project from template
**Permission required:** `codestar:CreateProjectFromTemplate`
**Severity:** HIGH

Can exploit an undocumented CodeStar API to create a project from a built-in template. This also creates a CloudFormation stack with an auto-generated service role, giving the attacker access to CloudFormation-level resource creation privileges.

---

### Method 26 — Add malicious Lambda layer
**Permission required:** `lambda:UpdateFunctionConfiguration`
**Severity:** HIGH

Can attach a Lambda layer to any existing function. The layer can override a library the function imports, injecting malicious code that executes under the function's IAM execution role whenever the function is invoked.

---

### Method 28 — Access existing SageMaker Jupyter notebook
**Permission required:** `sagemaker:CreatePresignedNotebookInstanceUrl`
**Severity:** HIGH

Can generate a presigned URL granting browser-based access to any existing SageMaker Jupyter notebook. Through the Jupyter terminal, the attacker retrieves the IAM credentials belonging to the notebook's execution role.

---

## Multi-Permission Combination Escalations

These escalation paths require **all listed permissions to be present together** in the same policy.
DarkState detects these as a set — this is a novel detection approach not found in most IAM scanners.

---

### Method 3 — Create EC2 instance with existing instance profile
**Permissions required:** `iam:PassRole` + `ec2:RunInstances`
**Severity:** CRITICAL

Can launch a new EC2 instance and attach an existing high-privilege instance profile to it. By connecting to the instance (via SSH or SSM), the attacker requests credentials from the EC2 metadata service (`169.254.169.254/latest/meta-data/iam/security-credentials/`) and gains all permissions associated with the instance profile.

---

### Method 14 — Update the AssumeRolePolicyDocument of a role
**Permissions required:** `iam:UpdateAssumeRolePolicy` + `sts:AssumeRole`
**Severity:** CRITICAL

Can rewrite the trust policy (assume role policy document) of any existing role to allow the attacker's principal to assume it. After updating the trust policy, the attacker calls `sts:AssumeRole` to receive temporary credentials with all permissions that role has.

---

### Method 15 — Pass role to new Lambda function and invoke it
**Permissions required:** `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction`
**Severity:** CRITICAL

Can create a Lambda function, attach a high-privilege IAM execution role to it, and invoke it directly. The function code calls any AWS API using the attached role's permissions. This gives the attacker access to all privileges associated with any Lambda service role in the account.

---

### Method 16 — Pass role to Lambda function, invoke it cross-account
**Permissions required:** `iam:PassRole` + `lambda:CreateFunction` + `lambda:AddPermission`
**Severity:** CRITICAL

Can create a Lambda function with a high-privilege role and use `lambda:AddPermission` to allow cross-account invocation. The attacker then triggers the function from a separate attacker-controlled AWS account, receiving results without needing direct invocation access.

---

### Method 17 — Pass role to Lambda function, trigger via DynamoDB
**Permissions required:** `iam:PassRole` + `lambda:CreateFunction` + `lambda:CreateEventSourceMapping`
**Severity:** HIGH

Can create a Lambda function with a high-privilege role and a DynamoDB event source mapping. When a record is inserted into the target DynamoDB table (by the attacker or any other process), the Lambda function executes automatically under the attached role's permissions — no direct invocation needed.

---

### Method 19 — Pass role to new Glue Development Endpoint
**Permissions required:** `iam:PassRole` + `glue:CreateDevEndpoint`
**Severity:** CRITICAL

Can create a new Glue development endpoint and attach any existing IAM service role to it. After the endpoint is provisioned, the attacker SSH into it and uses the AWS CLI — all API calls are made under the attached role's permissions.

---

### Method 21 — Pass role to CloudFormation stack
**Permissions required:** `iam:PassRole` + `cloudformation:CreateStack`
**Severity:** CRITICAL

Can create a CloudFormation stack and pass a high-privilege IAM role to it. All resources that CloudFormation creates (EC2 instances, IAM policies, Lambda functions, etc.) are provisioned using the passed role's permissions. The attacker can define a template that creates an admin-level backdoor.

---

### Method 22 — Pass role to Data Pipeline
**Permissions required:** `iam:PassRole` + `datapipeline:CreatePipeline` + `datapipeline:PutPipelineDefinition`
**Severity:** HIGH

Can create a Data Pipeline and define it to execute arbitrary AWS CLI commands on a schedule, using the permissions of the passed IAM role. Commands can create users, attach policies, or exfiltrate data — all operating under the role's permissions automatically.

---

### Method 24 — Pass role to new CodeStar project
**Permissions required:** `codestar:CreateProject` + `iam:PassRole`
**Severity:** CRITICAL

Can create a CodeStar project and pass a high-privilege role to it. The default CodeStar service role has permissions that allow full administrator escalation. All resources deployed within the project operate under the passed role's permissions.

---

### Method 25 — Create CodeStar project and associate as team member
**Permissions required:** `codestar:CreateProject` + `codestar:AssociateTeamMember`
**Severity:** HIGH

Can create a new CodeStar project and then assign themselves as the Owner of that project. CodeStar automatically attaches an IAM policy to the Owner, granting read access to multiple AWS services and full control over the CodeStar project.

---

### Method 27 — Pass role to new SageMaker Jupyter notebook
**Permissions required:** `iam:PassRole` + `sagemaker:CreateNotebookInstance` + `sagemaker:CreatePresignedNotebookInstanceUrl`
**Severity:** HIGH

Can create a new SageMaker Jupyter notebook instance with a high-privilege IAM execution role attached, then immediately generate a presigned URL to access it. Through the Jupyter terminal, the attacker retrieves the role's temporary credentials from the instance metadata service.

---

## Risk Level Summary

| Severity | Count | Meaning |
|---|---|---|
| CRITICAL | 13 methods | Likely leads to full administrator access |
| HIGH | 15 methods | Significant privilege gain, may reach admin depending on environment |

---

## How DarkState Detects These

```
POST /parse-policy
{
  "policy_document": { "Statement": [...] }
}

Response includes:
  escalation_methods[]     ← all matched methods with method_id, type, permissions_found
  dangerous_patterns[]     ← wildcards and sts:AssumeRole scope checks
  risk_level               ← CRITICAL / HIGH / MEDIUM / LOW
  escalation_count         ← total number of escalation methods detected
```

Single-permission methods are detected per-action.
Multi-permission combos are detected by checking if the full required permission set
is a subset of all Allow actions in the policy — a set intersection check across
all statements in the document.
