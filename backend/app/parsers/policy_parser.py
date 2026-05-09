# ── Single-permission escalation methods ──────────────────────────────────────
# Each entry: action (lowercase) → {method_id, name, severity, description}
#
# Source: Rhino Security Labs — AWS IAM Privilege Escalation Methods
# https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/

_SINGLE_PERMISSION_ESCALATIONS = {
    "iam:createpolicyversion": {
        "method_id": 1,
        "name": "Create new policy version",
        "severity": "CRITICAL",
        "description": (
            "Can create a new IAM policy version with custom permissions "
            "and set it as default — grants full administrator access."
        ),
    },
    "iam:setdefaultpolicyversion": {
        "method_id": 2,
        "name": "Set default policy version to existing version",
        "severity": "HIGH",
        "description": (
            "Can switch the active policy version to any inactive version, "
            "potentially restoring overly permissive historical permissions."
        ),
    },
    "iam:createaccesskey": {
        "method_id": 4,
        "name": "Create new user access key",
        "severity": "HIGH",
        "description": (
            "Can create access keys for other IAM users, gaining their "
            "full set of permissions."
        ),
    },
    "iam:createloginprofile": {
        "method_id": 5,
        "name": "Create new login profile",
        "severity": "HIGH",
        "description": (
            "Can set a console password for any user that has no login profile, "
            "gaining their permissions via AWS console login."
        ),
    },
    "iam:updateloginprofile": {
        "method_id": 6,
        "name": "Update existing login profile",
        "severity": "HIGH",
        "description": (
            "Can change the console password for any user that already has a "
            "login profile, taking over their account."
        ),
    },
    "iam:attachuserpolicy": {
        "method_id": 7,
        "name": "Attach policy to user",
        "severity": "CRITICAL",
        "description": (
            "Can attach any managed policy (including AdministratorAccess) "
            "directly to a user — full privilege escalation."
        ),
    },
    "iam:attachgrouppolicy": {
        "method_id": 8,
        "name": "Attach policy to group",
        "severity": "CRITICAL",
        "description": (
            "Can attach any managed policy to a group the attacker belongs to, "
            "gaining full administrator access."
        ),
    },
    "iam:attachrolepolicy": {
        "method_id": 9,
        "name": "Attach policy to role",
        "severity": "CRITICAL",
        "description": (
            "Can attach any managed policy (including AdministratorAccess) "
            "to a role the attacker can assume."
        ),
    },
    "iam:putuserpolicy": {
        "method_id": 10,
        "name": "Create/update inline policy for user",
        "severity": "CRITICAL",
        "description": (
            "Can write an arbitrary inline policy for any user, granting "
            "any permissions including full administrator access."
        ),
    },
    "iam:putgrouppolicy": {
        "method_id": 11,
        "name": "Create/update inline policy for group",
        "severity": "CRITICAL",
        "description": (
            "Can write an arbitrary inline policy for any group, granting "
            "any permissions including full administrator access."
        ),
    },
    "iam:putrolepolicy": {
        "method_id": 12,
        "name": "Create/update inline policy for role",
        "severity": "CRITICAL",
        "description": (
            "Can write an arbitrary inline policy for any role, granting "
            "any permissions including full administrator access."
        ),
    },
    "iam:addusertogroup": {
        "method_id": 13,
        "name": "Add user to group",
        "severity": "HIGH",
        "description": (
            "Can add any user (including themselves) to any IAM group, "
            "inheriting that group's permissions."
        ),
    },
    "lambda:updatefunctioncode": {
        "method_id": 18,
        "name": "Update existing Lambda function code",
        "severity": "HIGH",
        "description": (
            "Can replace the code of a Lambda function that has an IAM role "
            "attached, hijacking that role's permissions."
        ),
    },
    "glue:updatedevendpoint": {
        "method_id": 20,
        "name": "Update existing Glue Dev Endpoint",
        "severity": "HIGH",
        "description": (
            "Can update the SSH key of a Glue dev endpoint to gain shell "
            "access and steal the attached role's credentials."
        ),
    },
    "lambda:updatefunctionconfiguration": {
        "method_id": 26,
        "name": "Add malicious Lambda layer",
        "severity": "HIGH",
        "description": (
            "Can attach a Lambda layer that overrides a library used by the "
            "function, executing attacker code under the function's IAM role."
        ),
    },
    "sagemaker:createpresignednotebookinstanceurl": {
        "method_id": 28,
        "name": "Gain access to existing SageMaker Jupyter notebook",
        "severity": "HIGH",
        "description": (
            "Can generate a presigned URL to access any existing SageMaker "
            "notebook and steal the attached role's credentials via Jupyter UI."
        ),
    },
    "codestar:createprojectfromtemplate": {
        "method_id": 23,
        "name": "Create CodeStar project from template",
        "severity": "HIGH",
        "description": (
            "Can use an undocumented CodeStar API to create a project from a "
            "built-in template, escalating via the CloudFormation role created."
        ),
    },
}


# ── Multi-permission escalation methods ───────────────────────────────────────
# Each entry: {method_id, name, required (set of lowercase actions), severity, description}
# Detection: if ALL required permissions appear in effective Allow actions → escalation confirmed.

_MULTI_PERMISSION_ESCALATIONS = [
    {
        "method_id": 3,
        "name": "Create EC2 instance with existing instance profile",
        "required": {"iam:passrole", "ec2:runinstances"},
        "severity": "CRITICAL",
        "description": (
            "Can launch an EC2 instance with a high-privilege instance profile "
            "and retrieve its credentials from the metadata service."
        ),
    },
    {
        "method_id": 14,
        "name": "Update AssumeRolePolicyDocument of a role",
        "required": {"iam:updateassumerolepolicy", "sts:assumerole"},
        "severity": "CRITICAL",
        "description": (
            "Can rewrite the trust policy of any role to allow assumption, "
            "then assume it — granting all of that role's permissions."
        ),
    },
    {
        "method_id": 15,
        "name": "Pass role to new Lambda function and invoke it",
        "required": {"iam:passrole", "lambda:createfunction", "lambda:invokefunction"},
        "severity": "CRITICAL",
        "description": (
            "Can create a Lambda function with a high-privilege role attached "
            "and invoke it directly to run arbitrary AWS API calls."
        ),
    },
    {
        "method_id": 16,
        "name": "Pass role to Lambda function, invoke it cross-account",
        "required": {"iam:passrole", "lambda:createfunction", "lambda:addpermission"},
        "severity": "CRITICAL",
        "description": (
            "Can create a Lambda function with a high-privilege role, grant "
            "cross-account invocation, then trigger it from an attacker account."
        ),
    },
    {
        "method_id": 17,
        "name": "Pass role to Lambda function, trigger via DynamoDB",
        "required": {"iam:passrole", "lambda:createfunction", "lambda:createeventsourcemapping"},
        "severity": "HIGH",
        "description": (
            "Can create a Lambda function with an event source mapping to a "
            "DynamoDB table — function executes under the passed role when "
            "a record is written."
        ),
    },
    {
        "method_id": 19,
        "name": "Pass role to new Glue Development Endpoint",
        "required": {"iam:passrole", "glue:createdevendpoint"},
        "severity": "CRITICAL",
        "description": (
            "Can create a Glue dev endpoint with a high-privilege role and "
            "SSH into it to access credentials via the AWS CLI."
        ),
    },
    {
        "method_id": 21,
        "name": "Pass role to CloudFormation stack",
        "required": {"iam:passrole", "cloudformation:createstack"},
        "severity": "CRITICAL",
        "description": (
            "Can create a CloudFormation stack that deploys resources using "
            "the permissions of the passed role — including admin-level actions."
        ),
    },
    {
        "method_id": 22,
        "name": "Pass role to Data Pipeline",
        "required": {"iam:passrole", "datapipeline:createpipeline", "datapipeline:putpipelinedefinition"},
        "severity": "HIGH",
        "description": (
            "Can create a Data Pipeline that runs arbitrary AWS CLI commands "
            "on an interval using the permissions of the passed role."
        ),
    },
    {
        "method_id": 24,
        "name": "Pass role to new CodeStar project",
        "required": {"codestar:createproject", "iam:passrole"},
        "severity": "CRITICAL",
        "description": (
            "Can create a CodeStar project and pass a role to it — the default "
            "CodeStar service role can escalate to full administrator."
        ),
    },
    {
        "method_id": 25,
        "name": "Create CodeStar project and associate as team member",
        "required": {"codestar:createproject", "codestar:associateteammember"},
        "severity": "HIGH",
        "description": (
            "Can create a CodeStar project then add themselves as Owner, "
            "attaching an IAM policy that grants CodeStar and read-only access."
        ),
    },
    {
        "method_id": 27,
        "name": "Pass role to new SageMaker Jupyter notebook",
        "required": {
            "iam:passrole",
            "sagemaker:createnotebookinstance",
            "sagemaker:createpresignednotebookinstanceurl",
        },
        "severity": "HIGH",
        "description": (
            "Can create a SageMaker notebook with a high-privilege role and "
            "access it via presigned URL to steal credentials through Jupyter."
        ),
    },
]


# ── Conditions that are hard for an attacker to bypass ───────────────────────
# Presence of any of these in a Condition block downgrades the escalation severity.
_HARD_BYPASS_CONDITIONS = {
    "aws:multifactorauthpresent",   # MFA required
    "aws:sourceip",                  # IP allow-list
    "aws:sourcevpc",                 # VPC restriction
    "aws:sourcevpce",               # VPC endpoint restriction
    "aws:principalorgid",           # Org membership required
    "aws:principalorgpaths",        # Org path restriction
}


# ── Public API ─────────────────────────────────────────────────────────────────

def parse_policy(
    policy_doc: dict,
    permission_boundary: dict = None,
    scp: dict = None,
) -> dict:
    """
    Parse an IAM JSON policy document.

    Upgrade features implemented:
      1. Explicit Deny Precedence  — two-pass: collect Deny set first, filter Allow
      2. Resource-Aware Mapping    — bind every action to its resource ARN(s)
      3. NotAction Inversions      — expand NotAction to implied dangerous actions
      4. Condition Key Support     — detect MFA/IP/VPC gates, downgrade severity
      5. Boundary & SCP Awareness  — accept optional boundary/SCP, filter actions

    Returns structured results ready for the API response or graph ingestion.
    """

    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    # ── Pass 1: Build the effective deny set ──────────────────────────────────
    # Explicit Deny always wins over Allow in AWS IAM evaluation.
    denied_actions = _collect_deny_set(statements)

    # ── Pass 1b: Collect actions allowed by boundary and SCP ─────────────────
    # Boundary / SCP act as invisible ceilings — even if a policy allows an
    # action, if the boundary or SCP does not allow it, the action is blocked.
    boundary_allowed = _collect_policy_allowed(permission_boundary) if permission_boundary else None
    scp_allowed      = _collect_policy_allowed(scp)               if scp               else None

    # ── Pass 2: Collect effective Allow actions (deny-filtered, resource-aware)
    parsed_statements = []
    all_actions: set         = set()           # effective allowed action strings (lowercase)
    action_resources: dict   = {}              # action_lower → set of resource ARNs
    action_conditions: dict  = {}              # action_lower → list of condition dicts
    not_action_flags: list   = []              # human-readable notes about NotAction stmts

    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue

        resources = stmt.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]

        conditions = stmt.get("Condition") or {}
        principal  = stmt.get("Principal", None)

        # ── Resolve the action list (handles both Action and NotAction) ───────
        if "NotAction" in stmt:
            raw_actions, not_action_note = _expand_not_action(stmt["NotAction"])
            not_action_flags.append(not_action_note)
        else:
            raw_actions = stmt.get("Action", [])
            if isinstance(raw_actions, str):
                raw_actions = [raw_actions]

        # ── Filter each action through deny / boundary / SCP ─────────────────
        effective_actions = []
        for action in raw_actions:
            a = action.lower()
            if _is_denied(a, denied_actions):
                continue
            if boundary_allowed is not None and not _is_allowed_by(a, boundary_allowed):
                continue
            if scp_allowed is not None and not _is_allowed_by(a, scp_allowed):
                continue

            effective_actions.append(a)
            all_actions.add(a)

            # Resource binding
            if a not in action_resources:
                action_resources[a] = set()
            action_resources[a].update(resources)

            # Condition tracking
            if conditions:
                if a not in action_conditions:
                    action_conditions[a] = []
                action_conditions[a].append(conditions)

        if effective_actions:
            parsed_statements.append({
                "effect":     "Allow",
                "actions":    effective_actions,
                "resources":  resources,
                "principal":  principal,
                "conditions": conditions or None,
            })

    # ── Collect findings ──────────────────────────────────────────────────────
    escalation_methods = []
    dangerous_patterns = []

    # 1. Wildcards and sts:AssumeRole (resource-aware)
    for stmt in parsed_statements:
        for action in stmt["actions"]:
            _check_wildcards_and_assume(action, stmt["resources"], dangerous_patterns)

    # 2. Single-permission escalations
    for action_lower in all_actions:
        if action_lower in _SINGLE_PERMISSION_ESCALATIONS:
            method = _SINGLE_PERMISSION_ESCALATIONS[action_lower]
            severity, condition_notes = _apply_condition_downgrade(
                method["severity"], action_conditions.get(action_lower, [])
            )
            escalation_methods.append({
                "method_id":        method["method_id"],
                "name":             method["name"],
                "type":             "single-permission",
                "permissions_found": [action_lower],
                "severity":         severity,
                "description":      method["description"],
                "resources":        sorted(action_resources.get(action_lower, set())),
                "condition_notes":  condition_notes,
            })

    # 3. Multi-permission combination escalations
    for method in _MULTI_PERMISSION_ESCALATIONS:
        if not method["required"].issubset(all_actions):
            continue

        # Resource-aware check: every required action must be allowed on at
        # least one resource (non-empty resource set confirms it is live).
        resource_gaps = [
            a for a in method["required"]
            if not action_resources.get(a)
        ]
        if resource_gaps:
            continue  # permission exists in all_actions but has no resource binding

        # Condition downgrade: use the most restrictive condition across all
        # required actions (any hard gate on any one action is sufficient).
        combined_conditions = []
        for a in method["required"]:
            combined_conditions.extend(action_conditions.get(a, []))

        severity, condition_notes = _apply_condition_downgrade(
            method["severity"], combined_conditions
        )

        escalation_methods.append({
            "method_id":        method["method_id"],
            "name":             method["name"],
            "type":             "multi-permission-combo",
            "permissions_found": sorted(method["required"]),
            "severity":         severity,
            "description":      method["description"],
            "resources":        sorted(
                set.union(*[action_resources.get(a, set()) for a in method["required"]])
            ),
            "condition_notes":  condition_notes,
        })

    # Sort by method_id so output is deterministic
    escalation_methods.sort(key=lambda m: m["method_id"])

    overall_severity = _overall_risk(escalation_methods, dangerous_patterns)

    result = {
        "statement_count":   len(parsed_statements),
        "statements":        parsed_statements,
        "escalation_methods": escalation_methods,
        "escalation_count":  len(escalation_methods),
        "dangerous_patterns": dangerous_patterns,
        "risk_level":        overall_severity,
    }

    if not_action_flags:
        result["not_action_warnings"] = not_action_flags

    if denied_actions:
        result["explicit_denies"] = sorted(denied_actions)

    return result


def extract_resource_names(policy_doc: dict) -> list:
    """
    Return a flat list of concrete resource ARNs from a policy document.
    Wildcard-only resources ("*") are excluded — they don't map to a graph node.
    """
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    seen = set()
    resources = []

    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        stmt_resources = stmt.get("Resource", [])
        if isinstance(stmt_resources, str):
            stmt_resources = [stmt_resources]
        for r in stmt_resources:
            if r != "*" and r not in seen:
                seen.add(r)
                resources.append(r)

    return resources


# ── Internals ──────────────────────────────────────────────────────────────────

def _collect_deny_set(statements: list) -> set:
    """
    Pass 1 — collect every explicitly Denied action (lowercase) from all
    Deny statements in the policy.  Wildcards are stored as-is so that
    _is_denied() can match them against specific actions.
    """
    denied = set()
    for stmt in statements:
        if stmt.get("Effect") != "Deny":
            continue
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        for a in actions:
            denied.add(a.lower())
    return denied


def _collect_policy_allowed(policy_doc: dict) -> set:
    """
    Collect all Allow actions from a permission boundary or SCP document.
    Returns a set of lowercase action strings.
    If the policy allows "*" (everything), returns the sentinel {"*"}.
    """
    if not policy_doc:
        return {"*"}   # no boundary / SCP = unrestricted

    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    allowed = set()
    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        for a in actions:
            if a == "*":
                return {"*"}   # unrestricted — boundary doesn't limit anything
            allowed.add(a.lower())
    return allowed


def _is_denied(action_lower: str, denied_actions: set) -> bool:
    """
    Return True if the action is blocked by the deny set.
    Handles exact matches, service wildcards (iam:*), and the blanket wildcard (*).
    """
    if action_lower in denied_actions:
        return True
    if "*" in denied_actions:
        return True
    service = action_lower.split(":")[0]
    if f"{service}:*" in denied_actions:
        return True
    return False


def _is_allowed_by(action_lower: str, allowed_set: set) -> bool:
    """
    Return True if action_lower is permitted by the allowed_set
    (used for boundary / SCP evaluation).
    """
    if "*" in allowed_set:
        return True
    if action_lower in allowed_set:
        return True
    service = action_lower.split(":")[0]
    if f"{service}:*" in allowed_set:
        return True
    return False


def _expand_not_action(not_action) -> tuple:
    """
    NotAction means "Allow everything EXCEPT the listed actions."
    We scan all known dangerous actions and return those that are implicitly
    granted (i.e., not in the NotAction exclusion list).

    Returns (implied_dangerous_actions: list, warning_note: str).
    """
    if isinstance(not_action, str):
        not_action = [not_action]

    excluded_lower = {a.lower() for a in not_action}

    # All dangerous actions we know about
    all_dangerous = set(_SINGLE_PERMISSION_ESCALATIONS.keys())
    for m in _MULTI_PERMISSION_ESCALATIONS:
        all_dangerous.update(m["required"])
    all_dangerous.update({
        "sts:assumerole",
        "s3:getobject", "s3:putobject", "s3:deleteobject", "s3:listbucket",
    })

    implied = []
    for action in all_dangerous:
        # Skip if directly excluded
        if action in excluded_lower:
            continue
        # Skip if covered by a service-level exclusion (e.g., "NotAction": "iam:*")
        service = action.split(":")[0]
        if f"{service}:*" in excluded_lower or "*" in excluded_lower:
            continue
        implied.append(action)

    note = (
        f"NotAction detected — policy grants access to everything EXCEPT "
        f"{not_action}. Implicitly allows {len(implied)} known dangerous action(s)."
    )
    return implied, note


def _apply_condition_downgrade(severity: str, conditions_list: list) -> tuple:
    """
    If any hard-to-bypass condition key is present, downgrade the severity
    one level (CRITICAL → HIGH, HIGH → MEDIUM).

    Returns (adjusted_severity, notes_list).
    """
    notes = []
    for conditions in conditions_list:
        for _operator, condition_block in conditions.items():
            for key in condition_block.keys():
                if key.lower() in _HARD_BYPASS_CONDITIONS:
                    notes.append(
                        f"Gated by condition '{key}' — difficult for attacker to bypass; "
                        f"severity downgraded"
                    )
                    # Downgrade once — don't keep downgrading for multiple conditions
                    if severity == "CRITICAL":
                        severity = "HIGH"
                    elif severity == "HIGH":
                        severity = "MEDIUM"
                    break   # one hard condition is enough to trigger downgrade

    return severity, notes


def _check_wildcards_and_assume(action: str, resources: list, out: list):
    action_lower = action.lower()

    if action == "*":
        out.append({
            "pattern":  "*",
            "severity": "CRITICAL",
            "reason":   "Action '*' grants unrestricted access to all AWS services",
        })
        return

    if action_lower.endswith(":*"):
        service = action_lower.split(":")[0].upper()
        out.append({
            "pattern":  action,
            "severity": "CRITICAL",
            "reason":   f"Wildcard action '{action}' grants full {service} control",
        })
        return

    if action_lower == "sts:assumerole":
        for resource in resources:
            if resource == "*":
                out.append({
                    "pattern":  "sts:AssumeRole on *",
                    "severity": "CRITICAL",
                    "reason":   "Can assume ANY role in the account — full privilege escalation vector",
                })
            else:
                out.append({
                    "pattern":  f"sts:AssumeRole on {resource}",
                    "severity": "HIGH",
                    "reason":   "Can assume a specific role — potential escalation path",
                })
        return

    _S3_SENSITIVE = {"s3:getobject", "s3:putobject", "s3:deleteobject", "s3:listbucket"}
    if action_lower in _S3_SENSITIVE:
        for resource in resources:
            if resource == "*":
                out.append({
                    "pattern":  f"{action} on *",
                    "severity": "HIGH",
                    "reason":   f"'{action}' applies to all S3 buckets — broad data exposure risk",
                })


def _overall_risk(escalation_methods: list, dangerous_patterns: list) -> str:
    all_severities = (
        [m["severity"] for m in escalation_methods]
        + [p["severity"] for p in dangerous_patterns]
    )
    if "CRITICAL" in all_severities:
        return "CRITICAL"
    if "HIGH" in all_severities:
        return "HIGH"
    if all_severities:
        return "MEDIUM"
    return "LOW"
