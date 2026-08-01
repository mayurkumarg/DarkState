"""
IAM policy parser.

Detects privilege escalation potential in a policy document by matching its
effective permissions against the escalation registry, accounting for explicit
Deny statements, NotAction expansion, permission boundaries, and SCPs.

The escalation tables come from app.parsers.escalation_registry, which owns
loading app/data/escalation_registry.json. To add or change a detection, edit
that JSON — the parsing logic below (_is_denied, _expand_not_action, and the
rest) is independent of the threat intelligence data, which is the point of
keeping them separate.
"""

from app.parsers.escalation_registry import (
    ESCALATION_REGISTRY,
    HARD_BYPASS_CONDITIONS,
)

# Single-permission escalations: holding this one action is enough.
# action -> method metadata
_SINGLE_PERMISSION_ESCALATIONS: dict[str, dict] = {
    method["permissions"][0]: {
        "method_id": method["method_id"],
        "name": method["name"],
        "severity": method["severity"],
        "description": method["description"],
    }
    for method in ESCALATION_REGISTRY.values()
    if method["type"] == "single" and method["permissions"]
}

# Combo escalations: every listed action must be held together.
_MULTI_PERMISSION_ESCALATIONS: list[dict] = [
    {
        "method_id": method["method_id"],
        "name": method["name"],
        "required": set(method["permissions"]),
        "severity": method["severity"],
        "description": method["description"],
    }
    for method in ESCALATION_REGISTRY.values()
    if method["type"] == "multi"
]

# Condition keys an attacker cannot readily satisfy. A grant guarded by one of
# these is real but much harder to exploit, so its severity is downgraded.
_HARD_BYPASS_CONDITIONS: set[str] = {condition.lower() for condition in HARD_BYPASS_CONDITIONS}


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

    # ── Wildcard expansion ────────────────────────────────────────────────────
    # "Action": "*" or "Action": "iam:*" means ALL permissions are granted.
    # Expand these to every known dangerous action so escalation detection works.
    _expand_wildcards_into(all_actions, action_resources)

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


def _expand_wildcards_into(all_actions: set, action_resources: dict):
    """
    If the policy grants Action:"*" or a service wildcard like "iam:*",
    expand all_actions to include every known escalation permission.
    This ensures AdministratorAccess and similar policies are correctly
    detected as granting all escalation methods.
    """
    # Build the full set of dangerous actions from the registry
    all_dangerous: set[str] = set(_SINGLE_PERMISSION_ESCALATIONS.keys())
    for m in _MULTI_PERMISSION_ESCALATIONS:
        all_dangerous.update(m["required"])

    has_blanket = "*" in all_actions
    service_wildcards = {a.split(":")[0] for a in all_actions if a.endswith(":*")}

    for dangerous in all_dangerous:
        if dangerous in all_actions:
            continue  # already present

        service = dangerous.split(":")[0]
        if has_blanket or service in service_wildcards:
            all_actions.add(dangerous)
            # Bind to wildcard resource if not already resource-bound
            if dangerous not in action_resources:
                action_resources[dangerous] = {"*"}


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
