"""
MongoDB connection for user accounts and AWS connection profiles.

Like the Neo4j client, the connection is lazy so the application starts even
when MongoDB is down; the failure surfaces on the first auth request as a 503
rather than as an import-time crash.
"""

import logging
import threading
from typing import Optional

from pymongo import ASCENDING, MongoClient
from pymongo.database import Database
from pymongo.errors import PyMongoError, ServerSelectionTimeoutError

from app.core.config import settings
from app.core.errors import UserStoreError

logger = logging.getLogger("darkstate.db.mongo")

_client: Optional[MongoClient] = None
_lock = threading.Lock()
_indexes_ready = False


def get_database() -> Database:
    """Return the application database, connecting on first use."""
    global _client

    if _client is None:
        with _lock:
            if _client is None:
                _client = MongoClient(
                    settings.mongo_uri,
                    serverSelectionTimeoutMS=5000,
                    connectTimeoutMS=5000,
                    appname="darkstate-backend",
                )

    return _client[settings.mongo_db]


def get_users_collection():
    """Return the users collection, ensuring its indexes exist."""
    db = get_database()
    _ensure_indexes(db)
    return db.users


def _ensure_indexes(db: Database) -> None:
    """Create the unique email index once per process."""
    global _indexes_ready
    if _indexes_ready:
        return

    try:
        db.users.create_index([("email", ASCENDING)], unique=True, name="uniq_email")
        _indexes_ready = True
        logger.info("MongoDB indexes ensured")
    except ServerSelectionTimeoutError as exc:
        raise UserStoreError(
            f"Cannot reach MongoDB at {_safe_uri()}. Is the database running?"
        ) from exc
    except PyMongoError as exc:
        logger.warning("Could not ensure MongoDB indexes: %s", exc)


def is_connected() -> bool:
    """Return True when MongoDB answers a ping."""
    try:
        get_database().client.admin.command("ping")
        return True
    except Exception:
        return False


def close() -> None:
    """Close the client on application shutdown."""
    global _client, _indexes_ready
    with _lock:
        if _client is not None:
            _client.close()
            _client = None
            _indexes_ready = False
            logger.info("MongoDB connection closed")


def _safe_uri() -> str:
    """Return the Mongo URI with any embedded password removed."""
    uri = settings.mongo_uri
    if "@" not in uri:
        return uri
    scheme, _, rest = uri.partition("://")
    return f"{scheme}://***@{rest.split('@', 1)[1]}"
