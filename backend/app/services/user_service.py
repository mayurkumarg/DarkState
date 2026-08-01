"""
User accounts and their AWS connection profiles.

All MongoDB access for users lives here, so routes never build queries and the
encryption of stored AWS secret keys cannot be bypassed by accident: secrets
are encrypted on the way in and decrypted only when a collector actually needs
them.
"""

import logging
import uuid
from datetime import UTC, datetime

from pymongo.errors import DuplicateKeyError, PyMongoError, ServerSelectionTimeoutError

from app.core.config import settings
from app.core.errors import AuthError, ConflictError, NotFoundError, UserStoreError
from app.core.security import (
    create_access_token,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    mask_secret,
    verify_password,
)
from app.core.validation import validate_email, validate_password
from app.db.mongo import get_users_collection
from app.services import audit_service

logger = logging.getLogger("darkstate.services.user")


def _users():
    """Return the users collection, converting connection failures to 503s."""
    try:
        return get_users_collection()
    except UserStoreError:
        raise
    except (ServerSelectionTimeoutError, PyMongoError) as exc:
        raise UserStoreError("Cannot reach the user database") from exc


def _now() -> str:
    return datetime.now(UTC).isoformat()


# ── Accounts ──────────────────────────────────────────────────────────────────

def register(email: str, password: str, name: str = "") -> dict:
    """Create an account and return an access token."""
    email = validate_email(email)
    validate_password(password)

    user_id = str(uuid.uuid4())
    tenant_id = str(uuid.uuid4())

    try:
        _users().insert_one(
            {
                "_id": user_id,
                "email": email,
                "name": (name or "").strip(),
                "password_hash": hash_password(password),
                "tenant_id": tenant_id,
                "created_at": _now(),
                "aws_configured": False,
                "aws_connections": [],
                "active_connection_id": "",
            }
        )
    except DuplicateKeyError as exc:
        raise ConflictError("That email address is already registered") from exc
    except ServerSelectionTimeoutError as exc:
        raise UserStoreError("Cannot reach the user database") from exc

    logger.info("Registered user %s", email)
    return {
        "token": create_access_token(user_id, tenant_id),
        "user": {"user_id": user_id, "email": email, "name": name.strip(), "tenant_id": tenant_id},
    }


def authenticate(email: str, password: str) -> dict:
    """Verify credentials and return an access token."""
    email = validate_email(email)

    locked, remaining = audit_service.lockout_state(email)
    if locked:
        audit_service.record(
            audit_service.Event.LOGIN_FAILURE,
            actor=email,
            outcome="locked",
            detail={"reason": "account temporarily locked"},
        )
        raise AuthError(
            f"Too many failed sign-in attempts. Try again in {max(1, remaining // 60)} minute(s)."
        )

    user = _users().find_one({"email": email})

    # Same message either way — distinguishing them tells an attacker which
    # email addresses are registered.
    if not user or not verify_password(password, user.get("password_hash", "")):
        failures = audit_service.record_failed_login(email)

        # Attribute the attempt to the account it targeted when that account
        # exists, so its owner can see attempts against it — which is most of
        # the reason to keep an audit trail at all. The API response stays
        # identical either way, so this leaks nothing: only that tenant can read
        # their own log.
        tenant_id = user["tenant_id"] if user else ""
        user_id = str(user["_id"]) if user else ""

        audit_service.record(
            audit_service.Event.LOGIN_FAILURE,
            tenant_id=tenant_id,
            user_id=user_id,
            actor=email,
            outcome="failure",
            detail={"consecutive_failures": failures},
        )

        if failures >= settings.lockout_threshold:
            audit_service.record(
                audit_service.Event.ACCOUNT_LOCKED,
                tenant_id=tenant_id,
                user_id=user_id,
                actor=email,
                outcome="locked",
                detail={"minutes": settings.lockout_minutes},
            )

        raise AuthError("Invalid email or password")

    audit_service.clear_failed_logins(email)
    audit_service.record(
        audit_service.Event.LOGIN_SUCCESS,
        tenant_id=user["tenant_id"],
        user_id=str(user["_id"]),
        actor=email,
    )

    logger.info("Login successful for %s", email)
    return {
        "token": create_access_token(str(user["_id"]), user["tenant_id"]),
        "user": public_profile(user),
    }


def get_user(user_id: str) -> dict:
    user = _users().find_one({"_id": user_id})
    if not user:
        raise NotFoundError("User not found")
    return user


def public_profile(user: dict) -> dict:
    """The user representation safe to return over the API."""
    active = _active_connection(user)
    return {
        "user_id": str(user["_id"]),
        "email": user["email"],
        "name": user.get("name", ""),
        "tenant_id": user["tenant_id"],
        "aws_configured": user.get("aws_configured", False),
        "aws_region": (active or {}).get("aws_region", "us-east-1"),
        "aws_account_id": (active or {}).get("aws_account_id", ""),
        "aws_identity_arn": (active or {}).get("aws_identity_arn", ""),
        "aws_profile_name": (active or {}).get("profile_name", ""),
    }


# ── AWS connection profiles ───────────────────────────────────────────────────

def _active_connection(user: dict) -> dict | None:
    active_id = user.get("active_connection_id", "")
    return next(
        (conn for conn in user.get("aws_connections", []) if conn.get("id") == active_id), None
    )


def connection_summary(connection: dict) -> dict:
    """A connection profile with its secret redacted, safe to return."""
    return {
        "id": connection["id"],
        "profile_name": connection.get("profile_name") or connection.get("aws_account_id", ""),
        "aws_account_id": connection.get("aws_account_id", ""),
        "aws_identity_arn": connection.get("aws_identity_arn", ""),
        "aws_region": connection.get("aws_region", "us-east-1"),
        "aws_access_key_id": mask_secret(connection.get("aws_access_key_id", "")),
        "aws_role_arn": connection.get("aws_role_arn", ""),
        "created_at": connection.get("created_at", ""),
    }


def list_connections(user_id: str) -> dict:
    user = get_user(user_id)
    connections = user.get("aws_connections", [])
    return {
        "connections": [connection_summary(conn) for conn in connections],
        "active_id": user.get("active_connection_id", ""),
        "aws_configured": bool(connections and user.get("active_connection_id")),
    }


def save_connection(user_id: str, credentials: dict, identity: dict) -> dict:
    """
    Store a verified AWS connection profile.

    `identity` is the already-validated sts:GetCallerIdentity result, so this
    function never performs the AWS call itself. The secret access key is
    encrypted before it touches the database.
    """
    user = get_user(user_id)
    connections = user.get("aws_connections", [])
    account_id = identity["account_id"]
    profile_name = (credentials.get("profile_name") or "").strip() or account_id

    record = {
        "profile_name": profile_name,
        "aws_access_key_id": credentials["aws_access_key_id"],
        "aws_secret_access_key": encrypt_secret(credentials["aws_secret_access_key"]),
        "aws_region": credentials.get("aws_region", "us-east-1"),
        "aws_role_arn": credentials.get("aws_role_arn", ""),
        "aws_account_id": account_id,
        "aws_identity_arn": identity["arn"],
    }

    # Re-connecting an account already on file updates it rather than
    # accumulating duplicate profiles for the same account.
    existing = next((c for c in connections if c.get("aws_account_id") == account_id), None)
    if existing:
        existing.update(record)
        connection_id = existing["id"]
    else:
        connection_id = str(uuid.uuid4())
        connections.append({"id": connection_id, "created_at": _now(), **record})

    _update(user_id, {
        "aws_connections": connections,
        "active_connection_id": connection_id,
        "aws_configured": True,
    })

    logger.info("Saved AWS connection %s for account %s", connection_id, account_id)
    return {
        "status": "verified and saved",
        "connection_id": connection_id,
        "account_id": account_id,
        "arn": identity["arn"],
        "profile_name": profile_name,
        "aws_configured": True,
    }


def activate_connection(user_id: str, connection_id: str) -> dict:
    user = get_user(user_id)
    target = next(
        (c for c in user.get("aws_connections", []) if c.get("id") == connection_id), None
    )
    if not target:
        raise NotFoundError("AWS connection not found")

    _update(user_id, {"active_connection_id": connection_id, "aws_configured": True})
    return {
        "status": "switched",
        "active_id": connection_id,
        "profile_name": target.get("profile_name", target.get("aws_account_id", "")),
        "account_id": target.get("aws_account_id", ""),
    }


def delete_connection(user_id: str, connection_id: str) -> dict:
    user = get_user(user_id)
    remaining = [c for c in user.get("aws_connections", []) if c.get("id") != connection_id]

    if len(remaining) == len(user.get("aws_connections", [])):
        raise NotFoundError("AWS connection not found")

    active_id = user.get("active_connection_id", "")
    if active_id == connection_id:
        active_id = remaining[0]["id"] if remaining else ""

    _update(user_id, {
        "aws_connections": remaining,
        "active_connection_id": active_id,
        "aws_configured": bool(remaining),
    })
    return {"status": "deleted", "remaining": len(remaining), "active_id": active_id}


def delete_all_connections(user_id: str) -> dict:
    _update(user_id, {"aws_connections": [], "active_connection_id": "", "aws_configured": False})
    return {"status": "all AWS credentials removed"}


def get_active_credentials(user_id: str) -> dict | None:
    """
    Decrypted credentials for the user's active AWS connection.

    Returns None when the user has not connected an account, in which case the
    caller falls back to LocalStack.
    """
    user = get_user(user_id)
    if not user.get("aws_configured"):
        return None

    connection = _active_connection(user)
    if not connection:
        return None

    return {
        "aws_access_key_id": connection["aws_access_key_id"],
        "aws_secret_access_key": decrypt_secret(connection["aws_secret_access_key"]),
        "aws_region": connection.get("aws_region", "us-east-1"),
        "aws_role_arn": connection.get("aws_role_arn", "") or None,
        "aws_account_id": connection.get("aws_account_id", ""),
        "profile_name": connection.get("profile_name", ""),
    }


def _update(user_id: str, fields: dict) -> None:
    try:
        _users().update_one({"_id": user_id}, {"$set": fields})
    except ServerSelectionTimeoutError as exc:
        raise UserStoreError("Cannot reach the user database") from exc
