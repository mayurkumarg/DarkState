"""IAM policy parsing and escalation detection."""

from app.parsers.policy_parser import extract_resource_names, parse_policy


def policy(*statements) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(actions, resource="*", **extra) -> dict:
    return {"Effect": "Allow", "Action": actions, "Resource": resource, **extra}


def test_detects_single_permission_escalation():
    result = parse_policy(policy(allow(["iam:CreatePolicyVersion"])))

    assert any(method["method_id"] == 1 for method in result["escalation_methods"])
    assert result["risk_level"] == "CRITICAL"


def test_benign_policy_reports_no_escalation():
    result = parse_policy(policy(allow(["s3:GetObject"], "arn:aws:s3:::reports/*")))

    assert result["escalation_methods"] == []


def test_explicit_deny_suppresses_detection():
    """An escalation permission cancelled by an explicit Deny is not exploitable."""
    result = parse_policy(
        policy(
            allow(["iam:CreatePolicyVersion"]),
            {"Effect": "Deny", "Action": ["iam:CreatePolicyVersion"], "Resource": "*"},
        )
    )

    assert result["escalation_methods"] == []


def test_admin_wildcard_is_flagged():
    result = parse_policy(policy(allow("*")))

    assert result["risk_level"] == "CRITICAL"
    assert result["dangerous_patterns"]


def test_extracts_resource_names():
    names = extract_resource_names(
        policy(allow(["s3:GetObject"], ["arn:aws:s3:::prod-data/*", "arn:aws:s3:::logs"]))
    )

    assert "arn:aws:s3:::prod-data/*" in names or "prod-data" in str(names)


def test_handles_a_single_statement_object():
    """AWS permits Statement as an object rather than a list."""
    result = parse_policy({"Version": "2012-10-17", "Statement": allow(["s3:GetObject"])})

    assert result["statement_count"] >= 1


def test_empty_policy_is_safe():
    result = parse_policy({"Version": "2012-10-17", "Statement": []})

    assert result["escalation_methods"] == []
    assert result["risk_level"] in ("LOW", "NONE")


def test_permission_boundary_constrains_detection():
    """
    A boundary that does not grant the escalation action means the inline grant
    is ineffective, so it should not be reported as exploitable.
    """
    result = parse_policy(
        policy(allow(["iam:CreatePolicyVersion"])),
        permission_boundary=policy(allow(["s3:GetObject"], "*")),
    )

    assert result["escalation_methods"] == []
