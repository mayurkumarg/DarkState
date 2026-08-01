"""Validation, security primitives, the escalation registry, and the graph model."""

import pytest

from app.core.errors import AuthError, ValidationError
from app.core.security import (
    create_access_token,
    decode_access_token,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    mask_secret,
    verify_password,
)
from app.core.validation import (
    validate_email,
    validate_identifier,
    validate_password,
    validate_pagination,
    validate_policy_document,
    validate_scenario_request,
)
from app.graph.model import EdgeType, NodeType, is_high_privilege
from app.parsers.escalation_registry import (
    ESCALATION_REGISTRY,
    all_methods,
    get_method,
    methods_for_permission,
)
from tests.conftest import build_graph


# ── Validation ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value", ["DevUser", "Admin-Role", "role.name_1", "AWS-123456789012"])
def test_accepts_valid_identifiers(value):
    assert validate_identifier(value) == value


@pytest.mark.parametrize("value", ["", "   ", None, 42, "bad name!", "drop;table", "a" * 300])
def test_rejects_invalid_identifiers(value):
    with pytest.raises(ValidationError):
        validate_identifier(value)


def test_identifier_is_trimmed():
    assert validate_identifier("  DevUser  ") == "DevUser"


@pytest.mark.parametrize("value", ["a@b.co", "Analyst@Example.COM"])
def test_accepts_valid_emails(value):
    assert validate_email(value) == value.lower()


@pytest.mark.parametrize("value", ["nope", "a@b", "@b.com", "a b@c.com", ""])
def test_rejects_invalid_emails(value):
    with pytest.raises(ValidationError):
        validate_email(value)


def test_rejects_short_password():
    with pytest.raises(ValidationError):
        validate_password("short")


def test_pagination_is_clamped():
    assert validate_pagination(0, 5000) == (1, 100)
    assert validate_pagination(-3, 0) == (1, 20)
    assert validate_pagination(2, 50) == (2, 50)


def test_policy_document_requires_statement():
    with pytest.raises(ValidationError):
        validate_policy_document({"Version": "2012-10-17"})


def test_scenario_request_rejects_dangling_relationship():
    """A relationship naming an undeclared node used to fail silently."""
    with pytest.raises(ValidationError, match="undeclared node"):
        validate_scenario_request(
            {
                "scenario_name": "Test",
                "nodes": [{"type": "User", "name": "A"}],
                "relationships": [{"from": "A", "to": "GhostRole"}],
            }
        )


def test_scenario_request_rejects_duplicate_node():
    with pytest.raises(ValidationError, match="more than once"):
        validate_scenario_request(
            {
                "scenario_name": "Test",
                "nodes": [{"type": "User", "name": "A"}, {"type": "Role", "name": "A"}],
                "relationships": [],
            }
        )


def test_scenario_request_rejects_unknown_node_type():
    with pytest.raises(ValidationError, match="type must be one of"):
        validate_scenario_request(
            {
                "scenario_name": "Test",
                "nodes": [{"type": "Robot", "name": "A"}],
                "relationships": [],
            }
        )


def test_scenario_request_accepts_valid_payload():
    result = validate_scenario_request(
        {
            "scenario_name": "Test",
            "nodes": [{"type": "User", "name": "A"}, {"type": "Role", "name": "B"}],
            "relationships": [{"from": "A", "to": "B"}],
        }
    )
    assert result["scenario_name"] == "Test"


# ── Security ──────────────────────────────────────────────────────────────────

def test_password_round_trip():
    stored = hash_password("correct horse battery")
    assert stored != "correct horse battery"
    assert verify_password("correct horse battery", stored)
    assert not verify_password("wrong password", stored)


def test_password_beyond_bcrypt_limit_is_not_silently_truncated():
    """
    bcrypt ignores bytes past 72. Two long passwords sharing a 72-byte prefix
    must not verify against each other.
    """
    base = "x" * 72
    stored = hash_password(base + "AAAA")

    assert verify_password(base + "AAAA", stored)
    assert not verify_password(base + "BBBB", stored)


def test_verify_against_malformed_hash_returns_false():
    assert verify_password("anything", "not-a-hash") is False


def test_jwt_round_trip():
    claims = decode_access_token(create_access_token("user-1", "tenant-1"))

    assert claims == {"user_id": "user-1", "tenant_id": "tenant-1"}


def test_tampered_jwt_is_rejected():
    with pytest.raises(AuthError):
        decode_access_token("not.a.token")


def test_secret_encryption_round_trip():
    secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    ciphertext = encrypt_secret(secret)

    assert ciphertext != secret
    assert decrypt_secret(ciphertext) == secret


def test_legacy_plaintext_secret_still_readable():
    """Credentials stored before encryption existed must keep working."""
    assert decrypt_secret("AKIAIOSFODNN7EXAMPLE") == "AKIAIOSFODNN7EXAMPLE"


def test_mask_secret_hides_the_tail():
    masked = mask_secret("AKIAIOSFODNN7EXAMPLE")
    assert masked.startswith("AKIA")
    assert "IOSFODNN7EXAMPLE" not in masked


# ── Escalation registry ───────────────────────────────────────────────────────

def test_registry_is_populated():
    assert len(ESCALATION_REGISTRY) >= 25


def test_every_method_is_well_formed():
    for method in all_methods():
        assert method["name"]
        assert method["permissions"]
        assert method["severity"] in ("CRITICAL", "HIGH")
        assert 1 <= method["effort_score"] <= 5
        assert method["type"] in ("single", "multi")


def test_permissions_are_lowercase():
    for method in all_methods():
        for permission in method["permissions"]:
            assert permission == permission.lower()


def test_unknown_method_returns_empty():
    assert get_method(9999) == {}
    assert get_method(None) == {}


def test_permission_index_finds_methods():
    matches = methods_for_permission("iam:CreatePolicyVersion")
    assert any(method["method_id"] == 1 for method in matches)


# ── Graph model ───────────────────────────────────────────────────────────────

def test_high_privilege_detection():
    assert is_high_privilege("AdminRole")
    assert is_high_privilege("super-admin-role")
    assert not is_high_privilege("ReadOnlyRole")


def test_access_edges_are_kept_out_of_traversal(simple_graph):
    """HAS_ACCESS is data-plane reach, not a pivot an attacker can traverse."""
    assert all(edge.type != EdgeType.HAS_ACCESS for edge in simple_graph.edges)
    assert "secrets-bucket" in simple_graph.access["AdminRole"]


def test_graph_stats_counts_each_type(simple_graph):
    stats = simple_graph.stats()

    assert stats["users"] == 2
    assert stats["roles"] == 3
    assert stats["resources"] == 1
    assert stats["can_escalate_edges"] == 1
    assert stats["has_access_edges"] == 1


def test_reachability_respects_direction(simple_graph):
    assert simple_graph.can_reach("DevUser", "AdminRole")
    assert not simple_graph.can_reach("AdminRole", "DevUser")


def test_reachable_from_excludes_source(simple_graph):
    assert "DevUser" not in simple_graph.reachable_from("DevUser")


def test_edge_describes_itself():
    graph = build_graph(
        nodes=[{"type": NodeType.USER, "name": "U"}, {"type": NodeType.ROLE, "name": "R"}],
        relationships=[{"from": "U", "to": "R"}],
    )
    assert graph.edges[0].describe() == "U can assume R"
