"""
Input validation helpers.

Every validator raises app.core.errors.ValidationError, which the registered
exception handler turns into a 400 response — so routes call these directly
without wrapping them in try/except.
"""

import re
from typing import Any

from app.core.config import settings
from app.core.errors import ValidationError

# IAM names permit alphanumerics and +=,.@_- ; we also allow ':' and '/' so that
# scenario names generated from account IDs and ARNs survive validation.
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.\-+=,@/:]+$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")

MAX_IDENTIFIER_LENGTH = 256
MIN_PASSWORD_LENGTH = 8


def validate_identifier(
    value: Any,
    field_name: str = "identifier",
    max_length: int = MAX_IDENTIFIER_LENGTH,
) -> str:
    """Validate and normalise a graph identifier (user, role, scenario, resource)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field_name} must be a non-empty string")

    value = value.strip()

    if len(value) > max_length:
        raise ValidationError(f"{field_name} exceeds the maximum length of {max_length}")

    if not _IDENTIFIER_RE.match(value):
        raise ValidationError(
            f"{field_name} contains invalid characters — "
            "allowed: letters, digits, and _ . - + = , @ / :"
        )

    return value


def validate_scenario_name(value: Any) -> str:
    return validate_identifier(value, "scenario_name")


def validate_username(value: Any) -> str:
    return validate_identifier(value, "username")


def validate_role_name(value: Any) -> str:
    return validate_identifier(value, "role_name")


def validate_email(value: Any) -> str:
    """Validate and normalise an email address to lowercase."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("email must be a non-empty string")

    email = value.strip().lower()
    if len(email) > 320 or not _EMAIL_RE.match(email):
        raise ValidationError("email is not a valid address")

    return email


def validate_password(value: Any) -> str:
    """Enforce a minimum password strength at signup."""
    if not isinstance(value, str):
        raise ValidationError("password must be a string")

    if len(value) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"password must be at least {MIN_PASSWORD_LENGTH} characters long"
        )

    if len(value) > 1024:
        raise ValidationError("password exceeds the maximum length of 1024")

    return value


def validate_policy_document(policy: Any, field_name: str = "policy_document") -> dict:
    """Validate the shape of an IAM policy JSON document."""
    if not isinstance(policy, dict):
        raise ValidationError(f"{field_name} must be a JSON object")

    if "Statement" not in policy:
        raise ValidationError(f"{field_name} is missing the required 'Statement' field")

    statement = policy["Statement"]
    if not isinstance(statement, (list, dict)):
        raise ValidationError(f"{field_name} 'Statement' must be an object or a list")

    return policy


def validate_scenario_request(data: dict) -> dict:
    """
    Validate a scenario build payload and return it with identifiers normalised.

    Also enforces referential integrity: every relationship endpoint must name a
    node declared in the same payload, which previously failed silently as a
    Cypher MATCH that simply found nothing.
    """
    if not isinstance(data, dict):
        raise ValidationError("Request body must be a JSON object")

    data["scenario_name"] = validate_scenario_name(data.get("scenario_name"))

    nodes = data.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        raise ValidationError("nodes must be a non-empty list")

    if len(nodes) > settings.max_graph_nodes:
        raise ValidationError(
            f"scenario exceeds the maximum node count ({settings.max_graph_nodes})"
        )

    valid_types = {"User", "Role", "Resource"}
    declared: set[str] = set()

    for index, node in enumerate(nodes):
        if not isinstance(node, dict):
            raise ValidationError(f"nodes[{index}] must be an object")

        name = validate_identifier(node.get("name"), f"nodes[{index}].name")
        node_type = node.get("type")

        if node_type not in valid_types:
            raise ValidationError(
                f"nodes[{index}].type must be one of {sorted(valid_types)}, got {node_type!r}"
            )

        if name in declared:
            raise ValidationError(f"nodes[{index}].name '{name}' is declared more than once")

        node["name"] = name
        declared.add(name)

    relationships = data.get("relationships") or []
    if not isinstance(relationships, list):
        raise ValidationError("relationships must be a list")

    if len(relationships) > settings.max_graph_edges:
        raise ValidationError(
            f"scenario exceeds the maximum relationship count ({settings.max_graph_edges})"
        )

    valid_edges = {"CAN_ASSUME", "CAN_ESCALATE", "HAS_ACCESS"}

    for index, rel in enumerate(relationships):
        if not isinstance(rel, dict):
            raise ValidationError(f"relationships[{index}] must be an object")

        source = validate_identifier(rel.get("from"), f"relationships[{index}].from")
        target = validate_identifier(rel.get("to"), f"relationships[{index}].to")

        for endpoint, label in ((source, "from"), (target, "to")):
            if endpoint not in declared:
                raise ValidationError(
                    f"relationships[{index}].{label} references undeclared node '{endpoint}'"
                )

        rel_type = rel.get("type", "CAN_ASSUME")
        if rel_type not in valid_edges:
            raise ValidationError(
                f"relationships[{index}].type must be one of {sorted(valid_edges)}, got {rel_type!r}"
            )

        rel["from"] = source
        rel["to"] = target

    data["relationships"] = relationships
    return data


def validate_pagination(page: int, page_size: int, max_page_size: int = 100) -> tuple[int, int]:
    """Clamp pagination parameters into a safe range."""
    page = max(1, page if isinstance(page, int) else 1)
    page_size = page_size if isinstance(page_size, int) and page_size > 0 else 20
    return page, min(page_size, max_page_size)
