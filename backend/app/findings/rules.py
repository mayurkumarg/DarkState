"""
Detection rules.

Each rule is a generator that inspects the graph (and, where available, the
enriched IAM metadata gathered during collection) and yields Findings.

Rules are deliberately small and independent. Adding a detection means adding
one function and registering it — no other file changes.

A rule must:
  * state a consequence in `rationale`, not restate the condition;
  * put the facts that triggered it in `evidence`, so it can be verified;
  * give a remediation an engineer can act on today.
"""

from collections.abc import Callable, Iterator

from app.findings.model import Category, Finding, Severity
from app.graph.model import AttackGraph, NodeType, is_high_privilege

#: rule_id -> generator. Populated by the @rule decorator.
REGISTRY: dict[str, Callable] = {}

# An identity reachable by at least this many users is treated as broadly
# exposed — a misconfiguration on it is reachable by much of the organisation.
BROAD_REACH_THRESHOLD = 3

# A resource reachable by this many principals is over-shared.
RESOURCE_FANOUT_THRESHOLD = 4

ACCESS_KEY_MAX_AGE_DAYS = 90
CREDENTIAL_STALE_DAYS = 45


def rule(rule_id: str, controls: tuple[str, ...] = ()):
    """
    Register a detection rule.

    `controls` declares which compliance controls this rule can test. The
    compliance report needs that up front — without it, a control no rule
    covers would be indistinguishable from one that was tested and passed, and
    would be reported as compliant when nothing had checked it.
    """

    def decorator(func: Callable) -> Callable:
        func.rule_id = rule_id
        func.control_ids = controls
        REGISTRY[rule_id] = func
        return func

    return decorator


# ── Privilege escalation ──────────────────────────────────────────────────────

@rule("DS-ESC-001", controls=("CIS-1.16", "NIST-PR.AA-05", "NIST-ID.RA-01",))
def escalation_permission_held(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """
    An identity holds permissions enabling a known escalation technique.

    This is the highest-value detection in the product: it is the difference
    between "this role has iam:CreatePolicyVersion" (a fact) and "this role can
    make itself administrator" (a consequence).
    """
    seen: set[tuple[str, int | None]] = set()

    for edge in graph.edges:
        if not edge.is_escalation:
            continue

        key = (edge.source, edge.method_id)
        if key in seen:
            continue
        seen.add(key)

        permissions = list(edge.permissions)

        yield Finding(
            rule_id="DS-ESC-001",
            # The technique belongs in the title: one identity commonly holds
            # several, and without it the findings list shows what looks like
            # the same entry repeated.
            title=f"{edge.source} can escalate via {edge.method_name}",
            severity=Severity.CRITICAL if edge.severity == "CRITICAL" else Severity.HIGH,
            category=Category.PRIVILEGE_ESCALATION,
            entity=edge.source,
            entity_type=graph.node_type(edge.source),
            summary=(
                f"{edge.source} holds the permissions for '{edge.method_name}', "
                f"which grants a path to {edge.target}."
            ),
            rationale=(
                f"Anyone who compromises {edge.source} — or any identity that can assume it — "
                f"can execute this technique to obtain the privileges of {edge.target} without "
                f"needing any further access. The permission looks routine in the policy; the "
                f"consequence is a full privilege boundary bypass."
            ),
            remediation=(
                f"Remove {', '.join(permissions) or 'the escalation permissions'} from "
                f"{edge.source}, or constrain them with a Resource restriction and a condition "
                f"so they cannot target privileged roles."
            ),
            evidence={
                "technique": edge.method_name,
                "method_id": edge.method_id,
                "permissions": permissions,
                "escalates_to": edge.target,
                "attacker_effort": edge.effort,
            },
            control_ids=["CIS-1.16", "NIST-PR.AA-05", "NIST-ID.RA-01"],
        )


@rule("DS-ESC-002", controls=("CIS-1.15", "CIS-1.16", "NIST-PR.AA-05",))
def user_directly_escalates(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """A user — not a role — holds escalation permissions directly."""
    for edge in graph.edges:
        if not edge.is_escalation:
            continue
        if graph.node_type(edge.source) != NodeType.USER:
            continue

        yield Finding(
            rule_id="DS-ESC-002",
            title=f"User {edge.source} holds escalation permissions directly",
            severity=Severity.CRITICAL,
            category=Category.PRIVILEGE_ESCALATION,
            entity=edge.source,
            entity_type=NodeType.USER,
            summary=(
                f"The IAM user {edge.source} can escalate to {edge.target} without assuming "
                f"any role first."
            ),
            rationale=(
                "Escalation permissions on a long-lived user identity are far more dangerous "
                "than on a role. A role must be assumed, which is logged and can be constrained "
                "by a trust policy; a user's permissions apply the moment their access key is "
                "used, with no such checkpoint."
            ),
            remediation=(
                f"Move these permissions to a role that {edge.source} must explicitly assume, "
                "so the elevation is auditable and can be conditioned on MFA."
            ),
            evidence={"technique": edge.method_name, "escalates_to": edge.target},
            control_ids=["CIS-1.15", "CIS-1.16", "NIST-PR.AA-05"],
        )


# ── Excessive permissions ─────────────────────────────────────────────────────

@rule("DS-PERM-001", controls=("CIS-1.16", "NIST-PR.AA-05",))
def wildcard_administrator(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """An identity holds Action:* — full administrative privilege."""
    for name, node in graph.nodes.items():
        permissions = {permission.lower() for permission in node.permissions}
        if not permissions:
            continue

        wildcards = [permission for permission in permissions if permission in ("*", "*:*")]
        if not wildcards:
            continue

        yield Finding(
            rule_id="DS-PERM-001",
            title=f"{name} has unrestricted administrative permissions",
            severity=Severity.CRITICAL,
            category=Category.EXCESSIVE_PERMISSIONS,
            entity=name,
            entity_type=node.type,
            summary=f'{name} is granted Action "*" — every action on every resource.',
            rationale=(
                "Least privilege cannot be assessed for this identity because it has no limits. "
                "Compromising it is equivalent to compromising the account: the holder can read "
                "every secret, delete every backup, and grant themselves permanence."
            ),
            remediation=(
                f"Replace the wildcard grant on {name} with the specific actions it uses. "
                "Derive that list from CloudTrail or IAM Access Advisor rather than guessing."
            ),
            evidence={"granted_actions": sorted(wildcards)},
            remediation_command=(
                f"aws iam list-attached-role-policies --role-name {name}  "
                f"# then scope or detach the offending policy"
            ),
            control_ids=["CIS-1.16", "NIST-PR.AA-05"],
        )


@rule("DS-PERM-002", controls=("CIS-1.16", "NIST-PR.AA-05",))
def service_wildcard(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """An identity holds a service-wide wildcard on a sensitive service."""
    sensitive = {
        "iam": ("IAM", Severity.HIGH),
        "sts": ("STS", Severity.HIGH),
        "kms": ("KMS", Severity.HIGH),
        "secretsmanager": ("Secrets Manager", Severity.HIGH),
        "s3": ("S3", Severity.MEDIUM),
        "ec2": ("EC2", Severity.MEDIUM),
        "lambda": ("Lambda", Severity.MEDIUM),
        "dynamodb": ("DynamoDB", Severity.MEDIUM),
    }

    for name, node in graph.nodes.items():
        permissions = {permission.lower() for permission in node.permissions}
        if "*" in permissions:
            continue  # already reported as a full administrator

        for permission in sorted(permissions):
            service = permission.split(":")[0]
            if not permission.endswith(":*") or service not in sensitive:
                continue

            label, severity = sensitive[service]

            yield Finding(
                rule_id="DS-PERM-002",
                title=f"{name} has unrestricted {label} permissions",
                severity=severity,
                category=Category.EXCESSIVE_PERMISSIONS,
                entity=name,
                entity_type=node.type,
                summary=f"{name} is granted {permission} — every action in {label}.",
                rationale=(
                    f"A service-wide wildcard on {label} covers destructive and privilege-granting "
                    f"actions the identity almost certainly does not need. It also silently "
                    f"absorbs any new action AWS adds to {label} in future."
                    if service in ("iam", "sts", "kms", "secretsmanager")
                    else f"A service-wide wildcard on {label} grants read, write, and delete "
                    f"across every resource in the service, including ones created later."
                ),
                remediation=(
                    f"Replace {permission} on {name} with the specific {label} actions in use, "
                    "and scope them to named resource ARNs."
                ),
                evidence={"granted_action": permission, "service": service},
                control_ids=["CIS-1.16", "NIST-PR.AA-05"],
            )


@rule("DS-PERM-003", controls=("CIS-1.16", "NIST-PR.AA-05",))
def passrole_wildcard(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """iam:PassRole granted without a resource restriction."""
    for name, node in graph.nodes.items():
        permissions = {permission.lower() for permission in node.permissions}
        if "iam:passrole" not in permissions:
            continue

        compute = permissions & {
            "ec2:runinstances",
            "lambda:createfunction",
            "ecs:runtask",
            "glue:createdevendpoint",
            "sagemaker:createnotebookinstance",
            "cloudformation:createstack",
        }
        if not compute:
            continue

        yield Finding(
            rule_id="DS-PERM-003",
            title=f"{name} can pass a role to compute it controls",
            severity=Severity.HIGH,
            category=Category.PRIVILEGE_ESCALATION,
            entity=name,
            entity_type=node.type,
            summary=(
                f"{name} holds iam:PassRole together with {', '.join(sorted(compute))}."
            ),
            rationale=(
                "This pair is a complete escalation primitive. The identity can launch a compute "
                "resource carrying a more privileged role, then read that role's credentials from "
                "the instance metadata service — acquiring privileges it was never granted, "
                "without touching IAM again."
            ),
            remediation=(
                f"Restrict iam:PassRole on {name} to the specific role ARNs it must pass, and add "
                'an iam:PassedToService condition so the role can only reach the intended service.'
            ),
            evidence={"compute_actions": sorted(compute), "passrole": True},
            control_ids=["CIS-1.16", "NIST-PR.AA-05"],
        )


@rule("DS-PERM-004", controls=("CIS-1.15", "NIST-PR.AA-01",))
def user_with_inline_privilege(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """A user holds permissions directly rather than through a group."""
    direct = metadata.get("users_with_direct_policies", [])

    for name in direct:
        if not graph.has_node(name):
            continue

        yield Finding(
            rule_id="DS-PERM-004",
            title=f"User {name} has permissions attached directly",
            severity=Severity.LOW,
            category=Category.GOVERNANCE,
            entity=name,
            entity_type=NodeType.USER,
            summary=f"{name} receives permissions from a directly attached or inline policy.",
            rationale=(
                "Direct attachments bypass the group model, so effective access cannot be "
                "reviewed by looking at group membership. They are also routinely forgotten when "
                "someone changes team, leaving privilege that nobody is accountable for."
            ),
            remediation=(
                f"Move {name}'s permissions into an IAM group that reflects their function, and "
                "detach the direct policy."
            ),
            evidence={"attachment": "direct"},
            control_ids=["CIS-1.15", "NIST-PR.AA-01"],
        )


# ── Trust relationships ───────────────────────────────────────────────────────

@rule("DS-TRUST-001", controls=("CIS-1.16", "NIST-PR.IR-01", "NIST-PR.AA-05",))
def role_trusts_any_principal(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """A role's trust policy allows any AWS principal to assume it."""
    for role in metadata.get("roles_trusting_wildcard", []):
        yield Finding(
            rule_id="DS-TRUST-001",
            title=f"{role} can be assumed by any AWS principal",
            severity=Severity.CRITICAL,
            category=Category.TRUST_RELATIONSHIPS,
            entity=role,
            entity_type=NodeType.ROLE,
            summary=f'The trust policy of {role} permits Principal "*".',
            rationale=(
                "Any AWS account in the world can assume this role. This is not a theoretical "
                "exposure — role ARNs are guessable and are routinely enumerated. Whatever "
                "permissions this role holds are effectively public."
            ),
            remediation=(
                f"Restrict the trust policy of {role} to the specific account IDs, roles, or "
                "services that need it. If it must stay open, add an sts:ExternalId condition."
            ),
            evidence={"principal": "*"},
            remediation_command=(
                f"aws iam update-assume-role-policy --role-name {role} "
                f"--policy-document file://trust-policy.json"
            ),
            control_ids=["CIS-1.16", "NIST-PR.IR-01", "NIST-PR.AA-05"],
        )


@rule("DS-TRUST-002", controls=("NIST-PR.IR-01", "CIS-1.21",))
def cross_account_trust(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """A role trusts a principal in a different AWS account."""
    for entry in metadata.get("cross_account_trusts", []):
        role = entry.get("role")
        account = entry.get("account")
        if not role:
            continue

        yield Finding(
            rule_id="DS-TRUST-002",
            title=f"{role} trusts an external AWS account",
            severity=Severity.MEDIUM,
            category=Category.TRUST_RELATIONSHIPS,
            entity=role,
            entity_type=NodeType.ROLE,
            summary=f"{role} can be assumed by a principal in account {account}.",
            rationale=(
                "Cross-account trust extends this account's security boundary to include another "
                "one. The effective security of this role is now the weaker of the two accounts, "
                "and you do not control the other."
            ),
            remediation=(
                f"Confirm account {account} is an intended partner and still active. Add an "
                "sts:ExternalId condition to prevent the confused-deputy pattern."
            ),
            evidence={"external_account": account},
            control_ids=["NIST-PR.IR-01", "CIS-1.21"],
        )


@rule("DS-TRUST-003", controls=("NIST-PR.AA-05", "CIS-1.16",))
def trust_cycle(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """Two or more roles can assume each other, directly or transitively."""
    import networkx as nx

    if not graph.edges:
        return

    directed = nx.DiGraph()
    directed.add_nodes_from(graph.nodes)
    for edge in graph.edges:
        directed.add_edge(edge.source, edge.target)

    for component in nx.strongly_connected_components(directed):
        if len(component) < 2:
            continue

        members = sorted(component)
        has_privileged = any(is_high_privilege(name) for name in members)

        yield Finding(
            rule_id="DS-TRUST-003",
            title=f"{len(members)} identities form a circular trust relationship",
            severity=Severity.HIGH if has_privileged else Severity.MEDIUM,
            category=Category.TRUST_RELATIONSHIPS,
            entity=members[0],
            entity_type=graph.node_type(members[0]),
            summary=f"{', '.join(members)} can each reach the others.",
            rationale=(
                "Privilege inside a trust cycle is uniform: compromising any member yields all of "
                "them. This also defeats piecemeal remediation — removing one edge inside the "
                "cycle changes nothing, because another route around it remains."
            ),
            remediation=(
                "Break the cycle by removing the trust relationship that is least justified. "
                "Cycles are almost never intentional; they usually accumulate from copied trust "
                "policies."
            ),
            evidence={"members": members, "includes_privileged_role": has_privileged},
            control_ids=["NIST-PR.AA-05", "CIS-1.16"],
        )


# ── Credential hygiene and authentication ─────────────────────────────────────

@rule("DS-CRED-001", controls=("CIS-1.10", "NIST-PR.AA-03",))
def console_user_without_mfa(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """A user can sign in to the console but has no MFA device."""
    for name in metadata.get("console_users_without_mfa", []):
        yield Finding(
            rule_id="DS-CRED-001",
            title=f"{name} can sign in to the console without MFA",
            severity=Severity.HIGH,
            category=Category.AUTHENTICATION,
            entity=name,
            entity_type=NodeType.USER,
            summary=f"{name} has a console password and no MFA device registered.",
            rationale=(
                "A password alone is a single factor, and IAM console passwords are phished and "
                "reused like any other. Every permission this user holds is one credential-stuffing "
                "attempt away from an attacker."
            ),
            remediation=f"Register an MFA device for {name} and enforce it with an IAM condition.",
            evidence={"console_access": True, "mfa_devices": 0},
            remediation_command=f"aws iam list-mfa-devices --user-name {name}",
            control_ids=["CIS-1.10", "NIST-PR.AA-03"],
        )


@rule("DS-CRED-002", controls=("CIS-1.14", "NIST-PR.AA-01",))
def stale_access_key(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """An access key has not been rotated within the policy window."""
    for entry in metadata.get("stale_access_keys", []):
        name = entry.get("user")
        age = entry.get("age_days", 0)
        if not name:
            continue

        yield Finding(
            rule_id="DS-CRED-002",
            title=f"{name} has an access key {age} days old",
            severity=Severity.MEDIUM if age < 365 else Severity.HIGH,
            category=Category.CREDENTIAL_HYGIENE,
            entity=name,
            entity_type=NodeType.USER,
            summary=f"Access key {entry.get('key_id', '')} was created {age} days ago.",
            rationale=(
                f"An unrotated key that leaks stays valid indefinitely. After {age} days the "
                "chance it has been committed to a repository, pasted into a support ticket, or "
                "left on a decommissioned laptop is materially higher than for a fresh one."
            ),
            remediation=(
                f"Rotate the key for {name}: create a replacement, migrate consumers, then delete "
                "the old one. Prefer a role with temporary credentials over a long-lived key."
            ),
            evidence={"key_id": entry.get("key_id"), "age_days": age},
            remediation_command=f"aws iam create-access-key --user-name {name}",
            control_ids=["CIS-1.14", "NIST-PR.AA-01"],
        )


@rule("DS-CRED-003", controls=("CIS-1.13", "NIST-PR.AA-01",))
def multiple_active_keys(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """A user has more than one active access key."""
    for name in metadata.get("users_with_multiple_keys", []):
        yield Finding(
            rule_id="DS-CRED-003",
            title=f"{name} has two active access keys",
            severity=Severity.LOW,
            category=Category.CREDENTIAL_HYGIENE,
            entity=name,
            entity_type=NodeType.USER,
            summary=f"{name} has more than one access key in the active state.",
            rationale=(
                "Two keys double the credential surface and make it impossible to tell which one "
                "a given API call used, which complicates incident response. Outside a rotation "
                "window there is no reason to hold both."
            ),
            remediation=f"Delete the unused key for {name} once rotation is complete.",
            evidence={"active_keys": 2},
            control_ids=["CIS-1.13", "NIST-PR.AA-01"],
        )


@rule("DS-CRED-004", controls=("CIS-1.8", "CIS-1.9", "NIST-PR.AA-03",))
def weak_password_policy(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """The account password policy is weaker than the benchmark requires."""
    policy = metadata.get("password_policy")
    if not policy:
        return

    problems = []
    if policy.get("MinimumPasswordLength", 0) < 14:
        problems.append(f"minimum length is {policy.get('MinimumPasswordLength', 'unset')}, not 14")
    if not policy.get("PasswordReusePrevention"):
        problems.append("password reuse is not prevented")
    if not policy.get("RequireSymbols", False):
        problems.append("symbols are not required")
    if not policy.get("RequireNumbers", False):
        problems.append("numbers are not required")

    if not problems:
        return

    yield Finding(
        rule_id="DS-CRED-004",
        title="Account password policy is below the benchmark",
        severity=Severity.MEDIUM,
        category=Category.AUTHENTICATION,
        entity="account-password-policy",
        entity_type="Account",
        summary="; ".join(problems).capitalize() + ".",
        rationale=(
            "The password policy is the floor for every console user in the account. A weak floor "
            "means the weakest password in the organisation is the account's real authentication "
            "strength."
        ),
        remediation="Raise the account password policy to at least 14 characters with reuse prevention.",
        evidence={"policy": policy, "problems": problems},
        remediation_command=(
            "aws iam update-account-password-policy --minimum-password-length 14 "
            "--require-symbols --require-numbers --require-uppercase-characters "
            "--require-lowercase-characters --password-reuse-prevention 24"
        ),
        control_ids=["CIS-1.8", "CIS-1.9", "NIST-PR.AA-03"],
    )


# ── Data exposure ─────────────────────────────────────────────────────────────

@rule("DS-DATA-001", controls=("NIST-ID.AM-05", "NIST-PR.AA-05",))
def widely_accessible_resource(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """A resource is reachable by an unusually large share of identities."""
    if not graph.access:
        return

    accessors: dict[str, set[str]] = {}
    for principal, resources in graph.access.items():
        for resource in resources:
            accessors.setdefault(resource, set()).add(principal)

    for resource, principals in accessors.items():
        # Count everyone who can reach one of those principals, not just the
        # principals themselves — that is the number that matters.
        effective = set(principals)
        for user in graph.users:
            if any(graph.can_reach(user, principal) for principal in principals):
                effective.add(user)

        if len(effective) < RESOURCE_FANOUT_THRESHOLD:
            continue

        node = graph.nodes.get(resource)
        yield Finding(
            rule_id="DS-DATA-001",
            title=f"{resource} is reachable by {len(effective)} identities",
            severity=Severity.HIGH if len(effective) >= 8 else Severity.MEDIUM,
            category=Category.DATA_EXPOSURE,
            entity=resource,
            entity_type=NodeType.RESOURCE,
            summary=(
                f"{len(effective)} identities can reach {resource}, directly or by assuming a "
                f"role that can."
            ),
            rationale=(
                "Effective access to this resource is far wider than its direct grants suggest, "
                "because role assumption chains extend it. Any one of these identities being "
                "compromised exposes the data."
            ),
            remediation=(
                f"Review which principals genuinely need {resource}. Narrow the resource policy "
                "and the role assumption chains that reach it."
            ),
            evidence={
                "resource_type": node.resource_type if node else "Resource",
                "direct_principals": sorted(principals),
                "effective_identity_count": len(effective),
            },
            control_ids=["NIST-ID.AM-05", "NIST-PR.AA-05"],
        )


# ── Governance ────────────────────────────────────────────────────────────────

@rule("DS-GOV-001", controls=("CIS-1.12", "NIST-PR.AA-01",))
def orphaned_role(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """A privileged role that nothing can assume."""
    for name in graph.roles:
        if graph.incoming(name):
            continue
        if not is_high_privilege(name):
            continue
        # A service-linked role legitimately has no principal trust.
        if name in metadata.get("service_linked_roles", []):
            continue

        yield Finding(
            rule_id="DS-GOV-001",
            title=f"{name} is privileged but unreachable",
            severity=Severity.LOW,
            category=Category.GOVERNANCE,
            entity=name,
            entity_type=NodeType.ROLE,
            summary=f"{name} holds privileged permissions but no principal can assume it.",
            rationale=(
                "An unreachable privileged role is dormant risk. It is not exploitable today, but "
                "it is invisible in access reviews and becomes immediately dangerous the moment "
                "someone adds a trust relationship to it."
            ),
            remediation=f"Delete {name} if it is no longer used, or document why it must remain.",
            evidence={"inbound_trust_relationships": 0},
            control_ids=["CIS-1.12", "NIST-PR.AA-01"],
        )


@rule("DS-GOV-002", controls=("NIST-PR.AA-05", "CIS-1.16",))
def broadly_reachable_privileged_role(graph: AttackGraph, metadata: dict) -> Iterator[Finding]:
    """A privileged role that too many users can reach."""
    for name in graph.roles:
        if not is_high_privilege(name):
            continue

        reachers = [user for user in graph.users if graph.can_reach(user, name)]
        if len(reachers) < BROAD_REACH_THRESHOLD:
            continue

        yield Finding(
            rule_id="DS-GOV-002",
            title=f"{len(reachers)} users can reach the privileged role {name}",
            severity=Severity.HIGH,
            category=Category.EXCESSIVE_PERMISSIONS,
            entity=name,
            entity_type=NodeType.ROLE,
            summary=f"{name} is reachable by {', '.join(sorted(reachers)[:5])}"
            + (f" and {len(reachers) - 5} more." if len(reachers) > 5 else "."),
            rationale=(
                "Administrative access should be rare and deliberate. When this many identities "
                "can reach it, the privileged role stops being a controlled boundary and becomes "
                "the account's effective baseline — every one of these users is a route to it."
            ),
            remediation=(
                f"Reduce the number of assumption paths into {name}. Use the Remediation view to "
                "see the minimum set of changes that achieves this."
            ),
            evidence={"reachable_by_users": sorted(reachers), "user_count": len(reachers)},
            control_ids=["NIST-PR.AA-05", "CIS-1.16"],
        )


def all_rules() -> list[Callable]:
    """Every registered rule, in stable id order."""
    return [REGISTRY[rule_id] for rule_id in sorted(REGISTRY)]
