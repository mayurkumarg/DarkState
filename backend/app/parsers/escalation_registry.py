"""
Escalation Method Registry — loaded from registry.json at import time.

The JSON file is the single source of truth. This module builds the
in-memory lookup structures the rest of the codebase expects.

To add or update methods: edit registry.json, not this file.
"""

import json
from pathlib import Path

_REGISTRY_PATH = Path(__file__).parent / "registry.json"

with _REGISTRY_PATH.open() as _f:
    _RAW = json.load(_f)

# method_id (int) → full method dict (mirrors old ESCALATION_REGISTRY shape)
ESCALATION_REGISTRY: dict[int, dict] = {
    m["method_id"]: {
        "name":         m["name"],
        "permissions":  m["permissions"],
        "severity":     m["severity"],
        "effort_score": m.get("effort_score", 1),
        "aws_fix":      m.get("aws_fix", ""),
    }
    for m in _RAW["escalation_methods"]
}

# Effort score assigned to a plain sts:AssumeRole hop
CAN_ASSUME_EFFORT: int = _RAW["can_assume_effort"]


def get_method(method_id: int) -> dict:
    """Return metadata for a given escalation method_id, or an empty dict."""
    return ESCALATION_REGISTRY.get(method_id, {})
