"""
Application exception hierarchy and the handlers that translate it to HTTP.

Routes raise domain exceptions and never catch infrastructure errors
themselves; the handlers registered here own the mapping to status codes and
the shape of every error response body:

    {"error": {"code": "not_found", "message": "...", "details": [...]}}
"""

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("darkstate.errors")


# ── Domain exceptions ─────────────────────────────────────────────────────────

class DarkStateError(Exception):
    """Base class for every error DarkState raises deliberately."""

    status_code = 500
    code = "internal_error"
    message = "Internal server error"

    def __init__(self, message: str | None = None, details: Any = None):
        self.message = message or self.__class__.message
        self.details = details
        super().__init__(self.message)


class ValidationError(DarkStateError):
    """User input failed validation."""

    status_code = 400
    code = "validation_error"
    message = "Invalid request"


class NotFoundError(DarkStateError):
    """A requested scenario, node, or record does not exist."""

    status_code = 404
    code = "not_found"
    message = "Resource not found"


class ConflictError(DarkStateError):
    """The request conflicts with existing state (e.g. duplicate email)."""

    status_code = 409
    code = "conflict"
    message = "Resource already exists"


class AuthError(DarkStateError):
    """Authentication failed or was not supplied."""

    status_code = 401
    code = "unauthorized"
    message = "Not authenticated"


class GraphDatabaseError(DarkStateError):
    """Neo4j is unreachable or rejected a query."""

    status_code = 503
    code = "graph_unavailable"
    message = "Graph database unavailable"


class UserStoreError(DarkStateError):
    """MongoDB is unreachable."""

    status_code = 503
    code = "user_store_unavailable"
    message = "User database unavailable"


class CloudProviderError(DarkStateError):
    """The cloud provider (LocalStack or AWS) rejected a call."""

    status_code = 502
    code = "cloud_error"
    message = "Cloud provider request failed"


# ── Response shaping ──────────────────────────────────────────────────────────

def error_body(code: str, message: str, details: Any = None) -> dict:
    payload: dict[str, Any] = {"code": code, "message": message}
    if details:
        payload["details"] = details
    return {"error": payload}


def register_exception_handlers(app: FastAPI) -> None:
    """Attach the handlers that give every error a consistent response shape."""

    @app.exception_handler(DarkStateError)
    async def _darkstate_error(request: Request, exc: DarkStateError):
        log = logger.warning if exc.status_code < 500 else logger.error
        log("%s on %s: %s", exc.code, request.url.path, exc.message)
        return JSONResponse(
            status_code=exc.status_code,
            content=error_body(exc.code, exc.message, exc.details),
        )

    @app.exception_handler(RequestValidationError)
    async def _request_validation(request: Request, exc: RequestValidationError):
        details = [
            {
                "field": ".".join(str(part) for part in err.get("loc", []) if part != "body"),
                "message": err.get("msg", "invalid value"),
            }
            for err in exc.errors()
        ]
        logger.warning("Request validation failed on %s: %s", request.url.path, details)
        return JSONResponse(
            status_code=400,
            content=error_body("validation_error", "Request body failed validation", details),
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_exception(request: Request, exc: StarletteHTTPException):
        code = {401: "unauthorized", 403: "forbidden", 404: "not_found"}.get(
            exc.status_code, "http_error"
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=error_body(code, str(exc.detail)),
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        # Never leak internal details to the client; the traceback goes to logs.
        logger.exception("Unhandled error on %s", request.url.path)
        return JSONResponse(
            status_code=500,
            content=error_body("internal_error", "Internal server error"),
        )
