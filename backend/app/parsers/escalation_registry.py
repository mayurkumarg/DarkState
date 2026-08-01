"""
AWS IAM privilege escalation method registry.

app/data/escalation_registry.json is the single source of truth — add or edit
methods there, never here. The registry is versioned and refreshed by
scripts/update_registry.py.

Each method carries:
    method_id     stable numeric identifier referenced by graph edges
    permissions   the IAM actions that enable it (lowercase)
    type          "single" (one permission suffices) or "combo" (needs all)
    severity      CRITICAL or HIGH
    effort_score  attacker difficulty, 1 (trivial) to 5 (hard)
    aws_fix       concrete remediation command
"""

import json
import logging
from pathlib import Path

logger = logging.getLogger("darkstate.parsers.registry")

REGISTRY_PATH = Path(__file__).resolve().parent.parent / "data" / "escalation_registry.json"


def _load() -> dict:
    try:
        with REGISTRY_PATH.open(encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"Escalation registry not found at {REGISTRY_PATH}. "
            "The backend cannot detect privilege escalation without it."
        ) from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"Escalation registry at {REGISTRY_PATH} is not valid JSON: {exc}"
        ) from exc


_RAW = _load()

#: method_id -> method metadata
ESCALATION_REGISTRY: dict[int, dict] = {
    method["method_id"]: {
        "method_id": method["method_id"],
        "name": method["name"],
        "type": method.get("type", "single"),
        "permissions": [permission.lower() for permission in method["permissions"]],
        "severity": method["severity"],
        "effort_score": method.get("effort_score", 3),
        "description": method.get("description", ""),
        "aws_fix": method.get("aws_fix", ""),
    }
    for method in _RAW["escalation_methods"]
}

#: Effort assigned to a plain sts:AssumeRole hop — the cheapest possible move.
CAN_ASSUME_EFFORT: int = _RAW.get("can_assume_effort", 1)

#: Policy conditions that make a permission unusable in practice, so a grant
#: guarded by one of these should not be reported as an escalation.
HARD_BYPASS_CONDITIONS: list[str] = _RAW.get("hard_bypass_conditions", [])

REGISTRY_VERSION: str = str(_RAW.get("version", "unknown"))

#: permission -> the method_ids it participates in, for O(1) lookup during parsing.
PERMISSION_INDEX: dict[str, list[int]] = {}
for _method_id, _method in ESCALATION_REGISTRY.items():
    for _permission in _method["permissions"]:
        PERMISSION_INDEX.setdefault(_permission, []).append(_method_id)

logger.debug(
    "Loaded %d escalation methods (registry v%s)", len(ESCALATION_REGISTRY), REGISTRY_VERSION
)


def get_method(method_id: int | None) -> dict:
    """Return metadata for a method_id, or an empty dict when unknown."""
    if method_id is None:
        return {}
    return ESCALATION_REGISTRY.get(method_id, {})


def all_methods() -> list[dict]:
    """Return every registered method, ordered by id."""
    return [ESCALATION_REGISTRY[key] for key in sorted(ESCALATION_REGISTRY)]


def methods_for_permission(permission: str) -> list[dict]:
    """Return every method that uses a given IAM action."""
    return [get_method(method_id) for method_id in PERMISSION_INDEX.get(permission.lower(), [])]
