"""
Input validation and sanitization utilities for DarkState API.
Ensures all user inputs meet security and correctness requirements.
"""

import re
from typing import Optional, List, Dict, Any


class ValidationError(ValueError):
    """Raised when validation fails."""
    pass


def validate_identifier(value: str, field_name: str = "identifier", max_length: int = 256) -> str:
    """
    Validate an identifier (username, role name, scenario name, etc.).
    
    Rules:
    - Not empty or whitespace-only
    - Max length check
    - Alphanumeric, underscore, dash, dot allowed
    - No leading/trailing whitespace
    """
    if not value or not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a non-empty string")
    
    value = value.strip()
    if not value:
        raise ValidationError(f"{field_name} cannot be empty or whitespace-only")
    
    if len(value) > max_length:
        raise ValidationError(f"{field_name} exceeds maximum length of {max_length}")
    
    # Allow alphanumeric, underscore, dash, dot
    if not re.match(r"^[a-zA-Z0-9_.\-]+$", value):
        raise ValidationError(f"{field_name} contains invalid characters. Use alphanumeric, underscore, dash, or dot.")
    
    return value


def validate_scenario_name(scenario_name: str) -> str:
    """Validate scenario name."""
    return validate_identifier(scenario_name, "scenario_name", max_length=256)


def validate_username(username: str) -> str:
    """Validate IAM username."""
    return validate_identifier(username, "username", max_length=256)


def validate_role_name(role_name: str) -> str:
    """Validate IAM role name."""
    return validate_identifier(role_name, "role_name", max_length=256)


def validate_json_policy(policy: Dict[str, Any], field_name: str = "policy") -> Dict[str, Any]:
    """
    Validate an IAM policy JSON structure.
    
    Basic checks:
    - Must be a dict
    - Must have Version and Statement
    - Statement must be a list
    """
    if not isinstance(policy, dict):
        raise ValidationError(f"{field_name} must be a dictionary")
    
    if "Version" not in policy:
        raise ValidationError(f"{field_name} missing required 'Version' field")
    
    if "Statement" not in policy:
        raise ValidationError(f"{field_name} missing required 'Statement' field")
    
    if not isinstance(policy["Statement"], list):
        raise ValidationError(f"{field_name} 'Statement' must be a list")
    
    return policy


def validate_relationship_type(rel_type: str) -> str:
    """Validate relationship type."""
    valid_types = {"CAN_ASSUME", "CAN_ESCALATE", "HAS_ACCESS"}
    rel_type = rel_type.strip().upper()
    
    if rel_type not in valid_types:
        raise ValidationError(f"relationship type must be one of {valid_types}")
    
    return rel_type


def validate_page_number(page: int, page_size: int) -> tuple[int, int]:
    """Validate pagination parameters."""
    if not isinstance(page, int) or page < 1:
        page = 1
    if not isinstance(page_size, int) or page_size < 1:
        page_size = 20
    if page_size > 100:
        page_size = 100  # Cap at 100 items per page
    
    return page, page_size


def validate_non_empty_string(value: str, field_name: str = "value", max_length: int = 10000) -> str:
    """Validate a non-empty string field."""
    if not value or not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a non-empty string")
    
    value = value.strip()
    if not value:
        raise ValidationError(f"{field_name} cannot be empty")
    
    if len(value) > max_length:
        raise ValidationError(f"{field_name} exceeds maximum length of {max_length}")
    
    return value


def sanitize_cypher_param(value: Any, field_name: str = "parameter") -> Any:
    """
    Sanitize parameters for Cypher queries.
    Neo4j driver handles parameterization, but we add extra checks.
    """
    if isinstance(value, str):
        # Strings are safe when properly parameterized
        return value.strip() if len(value) < 10000 else value[:10000]
    elif isinstance(value, (int, float, bool, type(None))):
        return value
    elif isinstance(value, (list, dict)):
        # Basic structure check
        if len(str(value)) > 100000:  # Very large structures
            raise ValidationError(f"{field_name} is too large")
        return value
    else:
        raise ValidationError(f"{field_name} has unsupported type {type(value)}")


def validate_scenario_request(data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validate a scenario build request.
    
    Expected structure:
    {
        "scenario_name": str,
        "nodes": [{"type": str, "name": str, ...}],
        "relationships": [{"from": str, "to": str, ...}]
    }
    """
    if not isinstance(data, dict):
        raise ValidationError("Request must be a JSON object")
    
    if "scenario_name" not in data:
        raise ValidationError("Missing required field: scenario_name")
    
    data["scenario_name"] = validate_scenario_name(data["scenario_name"])
    
    if "nodes" not in data or not isinstance(data["nodes"], list):
        raise ValidationError("nodes must be a non-empty list")
    
    if len(data["nodes"]) == 0:
        raise ValidationError("scenario must contain at least one node")
    
    if len(data["nodes"]) > 10000:
        raise ValidationError("scenario exceeds maximum node count (10000)")
    
    # Validate each node
    for i, node in enumerate(data["nodes"]):
        if not isinstance(node, dict):
            raise ValidationError(f"node {i} must be a dictionary")
        if "name" not in node:
            raise ValidationError(f"node {i} missing 'name' field")
        if "type" not in node:
            raise ValidationError(f"node {i} missing 'type' field")
        
        node["name"] = validate_identifier(node["name"], f"node[{i}].name")
        node["type"] = validate_identifier(node["type"], f"node[{i}].type")
    
    # Validate relationships
    if "relationships" in data:
        if not isinstance(data["relationships"], list):
            raise ValidationError("relationships must be a list")
        
        if len(data["relationships"]) > 50000:
            raise ValidationError("scenario exceeds maximum relationship count (50000)")
        
        for i, rel in enumerate(data["relationships"]):
            if not isinstance(rel, dict):
                raise ValidationError(f"relationship {i} must be a dictionary")
            if "from" not in rel or "to" not in rel:
                raise ValidationError(f"relationship {i} missing 'from' or 'to' field")
            
            rel["from"] = validate_identifier(rel["from"], f"relationship[{i}].from")
            rel["to"] = validate_identifier(rel["to"], f"relationship[{i}].to")
    
    return data
