"""
Neo4j connection management.

The driver is created lazily on first use rather than at import time, so the
application (and the test suite) can start without a running database. Every
driver-level failure is normalised to GraphDatabaseError, which the registered
exception handler turns into a 503.
"""

import logging
import threading
from typing import Any, Optional

from neo4j import Driver, GraphDatabase
from neo4j.exceptions import AuthError as Neo4jAuthError
from neo4j.exceptions import Neo4jError, ServiceUnavailable

from app.core.config import settings
from app.core.errors import GraphDatabaseError

logger = logging.getLogger("darkstate.db.neo4j")


class Neo4jClient:
    """Thread-safe lazy wrapper around the Neo4j driver."""

    def __init__(self) -> None:
        self._driver: Optional[Driver] = None
        self._lock = threading.Lock()

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def _get_driver(self) -> Driver:
        if self._driver is not None:
            return self._driver

        with self._lock:
            if self._driver is not None:  # another thread won the race
                return self._driver

            try:
                driver = GraphDatabase.driver(
                    settings.neo4j_uri,
                    auth=(settings.neo4j_user, settings.neo4j_password),
                    connection_timeout=15.0,
                    max_connection_pool_size=50,
                    connection_acquisition_timeout=30.0,
                )
                driver.verify_connectivity()
            except Neo4jAuthError as exc:
                raise GraphDatabaseError(
                    "Neo4j rejected the configured credentials. Check NEO4J_USER / NEO4J_PASSWORD."
                ) from exc
            except (ServiceUnavailable, Neo4jError, OSError) as exc:
                raise GraphDatabaseError(
                    f"Cannot reach Neo4j at {settings.neo4j_uri}. Is the database running?"
                ) from exc

            logger.info("Neo4j connected at %s", settings.neo4j_uri)
            self._driver = driver
            return driver

    def close(self) -> None:
        """Close the driver and release pooled connections."""
        with self._lock:
            if self._driver is not None:
                self._driver.close()
                self._driver = None
                logger.info("Neo4j connection closed")

    # ── Queries ───────────────────────────────────────────────────────────────

    def run(self, query: str, parameters: Optional[dict] = None) -> list[dict[str, Any]]:
        """Execute a read/write Cypher query and return records as dictionaries."""
        if not query or not isinstance(query, str):
            raise ValueError("query must be a non-empty string")

        driver = self._get_driver()

        try:
            with driver.session() as session:
                result = session.run(query, parameters or {})
                return [record.data() for record in result]
        except ServiceUnavailable as exc:
            # The server went away after the driver was built — drop it so the
            # next call reconnects instead of reusing a dead pool.
            self.close()
            raise GraphDatabaseError("Neo4j became unavailable during the query") from exc
        except Neo4jError as exc:
            logger.error("Cypher error: %s", exc)
            logger.debug("Failing query: %s | params: %s", query, parameters)
            raise GraphDatabaseError(f"Graph query failed: {exc.code or exc}") from exc

    def run_write(self, query: str, parameters: Optional[dict] = None) -> list[dict[str, Any]]:
        """Execute a write query inside an explicit managed transaction."""
        driver = self._get_driver()

        try:
            with driver.session() as session:
                return session.execute_write(
                    lambda tx: [record.data() for record in tx.run(query, parameters or {})]
                )
        except ServiceUnavailable as exc:
            self.close()
            raise GraphDatabaseError("Neo4j became unavailable during the write") from exc
        except Neo4jError as exc:
            logger.error("Cypher write error: %s", exc)
            logger.debug("Failing query: %s | params: %s", query, parameters)
            raise GraphDatabaseError(f"Graph write failed: {exc.code or exc}") from exc

    # ── Diagnostics ───────────────────────────────────────────────────────────

    def is_connected(self) -> bool:
        """Return True when the database answers a trivial query."""
        try:
            self.run("RETURN 1 AS ok")
            return True
        except Exception:
            return False

    def server_version(self) -> Optional[str]:
        """Return the Neo4j server version, or None when unavailable."""
        try:
            rows = self.run("CALL dbms.components() YIELD versions RETURN versions[0] AS version")
            return rows[0]["version"] if rows else None
        except Exception:
            return None

    def ensure_indexes(self) -> None:
        """
        Create the indexes the analysis queries rely on.

        Every hot query filters nodes by (name) or (name, scenario); without
        these, Neo4j falls back to a full label scan on each request.
        """
        statements = [
            "CREATE INDEX darkstate_scenario_name IF NOT EXISTS FOR (s:Scenario) ON (s.name)",
            "CREATE INDEX darkstate_user_name IF NOT EXISTS FOR (u:User) ON (u.name)",
            "CREATE INDEX darkstate_role_name IF NOT EXISTS FOR (r:Role) ON (r.name)",
            "CREATE INDEX darkstate_resource_name IF NOT EXISTS FOR (r:Resource) ON (r.name)",
            "CREATE INDEX darkstate_user_scenario IF NOT EXISTS FOR (u:User) ON (u.scenario)",
            "CREATE INDEX darkstate_role_scenario IF NOT EXISTS FOR (r:Role) ON (r.scenario)",
            "CREATE INDEX darkstate_resource_scenario IF NOT EXISTS FOR (r:Resource) ON (r.scenario)",
        ]

        for statement in statements:
            try:
                self.run(statement)
            except GraphDatabaseError as exc:
                logger.warning("Could not create index (%s): %s", statement.split()[2], exc)

        logger.info("Neo4j indexes ensured")


neo4j_client = Neo4jClient()
