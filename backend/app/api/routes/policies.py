"""IAM policy analysis endpoints."""

from fastapi import APIRouter

from app.core.validation import validate_policy_document
from app.parsers.escalation_registry import REGISTRY_VERSION, all_methods
from app.parsers.policy_parser import extract_resource_names, parse_policy
from app.schemas.analysis import PolicyParseRequest

router = APIRouter(prefix="/policies", tags=["policies"])


@router.post("/parse", summary="Analyse an IAM policy document")
def parse(data: PolicyParseRequest) -> dict:
    """
    Detect privilege escalation potential in a policy.

    Accounts for explicit Deny, NotAction expansion, and — when supplied — the
    permission boundary and SCP that constrain the policy's effective grants.
    """
    document = validate_policy_document(data.policy_document)

    if data.permission_boundary is not None:
        validate_policy_document(data.permission_boundary, "permission_boundary")
    if data.scp is not None:
        validate_policy_document(data.scp, "scp")

    result = parse_policy(document, permission_boundary=data.permission_boundary, scp=data.scp)
    result["resource_names"] = extract_resource_names(document)
    return result


@router.get("/escalation-methods", summary="The escalation method registry")
def escalation_methods() -> dict:
    """Every privilege escalation technique DarkState detects."""
    methods = all_methods()
    return {
        "registry_version": REGISTRY_VERSION,
        "total": len(methods),
        "methods": methods,
    }
