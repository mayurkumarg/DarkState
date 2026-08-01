"""
Audit trail and brute-force lockout.

A security product that cannot answer "who scanned what, and when" is not
credible in an organisation — the first question after any incident is what
touched the data, and stdout logs that rotate away do not answer it.

Events are appended to MongoDB with a TTL index, so the collection cannot grow
without bound. Recording is best-effort: an audit write must never fail the
operation it is recording, because a logging outage that blocks scanning turns
an observability problem into an availability one.
"""

import contextlib
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from pymongo import ASCENDING, DESCENDING
from pymongo.errors import PyMongoError

from app.core.config import settings
from app.db.mongo import get_database

logger = logging.getLogger("darkstate.audit")


class Event:
    """Security-relevant actions worth keeping a record of."""

    LOGIN_SUCCESS = "auth.login.success"
    LOGIN_FAILURE = "auth.login.failure"
    ACCOUNT_LOCKED = "auth.account.locked"
    SIGNUP = "auth.signup"
    AWS_CREDENTIALS_SAVED = "cloud.credentials.saved"
    AWS_CREDENTIALS_REMOVED = "cloud.credentials.removed"
    COLLECTION_RUN = "cloud.collection.run"
    SCENARIO_DELETED = "scenario.deleted"
    GRAPH_CLEARED = "graph.cleared"
    REPORT_EXPORTED = "report.exported"
    SNAPSHOT_CAPTURED = "posture.snapshot.captured"


#: Events that describe a failure or a destructive action, surfaced separately.
SECURITY_RELEVANT = {
    Event.LOGIN_FAILURE,
    Event.ACCOUNT_LOCKED,
    Event.GRAPH_CLEARED,
    Event.SCENARIO_DELETED,
    Event.AWS_CREDENTIALS_SAVED,
    Event.AWS_CREDENTIALS_REMOVED,
}

_indexes_ready = False


def _collection():
    global _indexes_ready
    db = get_database()

    if not _indexes_ready:
        try:
            db.audit_log.create_index([("timestamp", DESCENDING)])
            db.audit_log.create_index([("tenant_id", ASCENDING), ("timestamp", DESCENDING)])
            # Expire old entries so the collection is self-limiting.
            db.audit_log.create_index(
                [("expires_at", ASCENDING)], expireAfterSeconds=0, name="audit_ttl"
            )
            _indexes_ready = True
        except PyMongoError as exc:
            logger.warning("Could not ensure audit indexes: %s", exc)

    return db.audit_log


def record(
    event: str,
    *,
    tenant_id: str = "",
    user_id: str = "",
    actor: str = "",
    outcome: str = "success",
    detail: dict[str, Any] | None = None,
    request_id: str = "",
    ip: str = "",
) -> None:
    """
    Append an event to the audit trail.

    Never raises. A failure here is logged and swallowed — losing an audit line
    is bad, but failing the user's scan because the audit store hiccuped is
    worse, and the application log still carries the event.
    """
    entry = {
        "event": event,
        "outcome": outcome,
        "tenant_id": tenant_id,
        "user_id": user_id,
        "actor": actor,
        "detail": detail or {},
        "request_id": request_id,
        "ip": ip,
        "timestamp": datetime.now(UTC),
        "expires_at": datetime.now(UTC) + timedelta(days=settings.audit_retention_days),
    }

    logger.info(
        "audit %s outcome=%s actor=%s detail=%s", event, outcome, actor or "anonymous", detail or {}
    )

    try:
        _collection().insert_one(dict(entry))
    except PyMongoError as exc:
        logger.warning("Could not persist audit event %s: %s", event, exc)


def query(
    tenant_id: str,
    event: str | None = None,
    limit: int = 100,
    security_only: bool = False,
) -> list[dict]:
    """Read the audit trail for one tenant, newest first."""
    criteria: dict[str, Any] = {"tenant_id": tenant_id}

    if event:
        criteria["event"] = event
    elif security_only:
        criteria["event"] = {"$in": sorted(SECURITY_RELEVANT)}

    try:
        rows = list(
            _collection()
            .find(criteria, {"_id": 0, "expires_at": 0})
            .sort("timestamp", DESCENDING)
            .limit(min(limit, 500))
        )
    except PyMongoError as exc:
        logger.warning("Could not read the audit trail: %s", exc)
        return []

    for row in rows:
        if isinstance(row.get("timestamp"), datetime):
            row["timestamp"] = row["timestamp"].isoformat()

    return rows


# ── Brute-force lockout ───────────────────────────────────────────────────────

def _attempts():
    return get_database().login_attempts


def record_failed_login(email: str) -> int:
    """
    Count a failed sign-in and return the running total.

    Rate limiting slows an attacker down; lockout stops a slow, distributed
    guessing campaign that stays under the rate limit on every individual
    connection.
    """
    try:
        result = _attempts().find_one_and_update(
            {"_id": email},
            {
                "$inc": {"failures": 1},
                "$set": {"last_failure": datetime.now(UTC)},
            },
            upsert=True,
            return_document=True,
        )
        return int(result.get("failures", 1)) if result else 1
    except PyMongoError as exc:
        logger.warning("Could not record failed login for %s: %s", email, exc)
        return 0


def clear_failed_logins(email: str) -> None:
    """Reset the counter after a successful sign-in."""
    with contextlib.suppress(PyMongoError):
        _attempts().delete_one({"_id": email})


def lockout_state(email: str) -> tuple[bool, int]:
    """
    Whether this account is currently locked, and for how many more seconds.

    The window is rolling: failures older than the lockout period no longer
    count, so a user who mistyped their password an hour ago is not punished
    for it now.
    """
    if not settings.lockout_enabled:
        return False, 0

    try:
        record_doc = _attempts().find_one({"_id": email})
    except PyMongoError:
        return False, 0

    if not record_doc:
        return False, 0

    failures = int(record_doc.get("failures", 0))
    if failures < settings.lockout_threshold:
        return False, 0

    last_failure = record_doc.get("last_failure")
    if not isinstance(last_failure, datetime):
        return False, 0

    if last_failure.tzinfo is None:
        last_failure = last_failure.replace(tzinfo=UTC)

    unlock_at = last_failure + timedelta(minutes=settings.lockout_minutes)
    remaining = (unlock_at - datetime.now(UTC)).total_seconds()

    if remaining <= 0:
        clear_failed_logins(email)
        return False, 0

    return True, int(remaining)
