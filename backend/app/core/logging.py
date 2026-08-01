"""
Logging setup.

Configuration is applied by calling configure_logging() once from the
application lifespan — importing this module has no side effects, so tests and
scripts can import application code without a logging handler being installed
or a log directory being created.
"""

import logging
import logging.handlers
import sys
from pathlib import Path

from app.core.config import REPO_ROOT, settings

CONSOLE_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)-28s | %(message)s"
FILE_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)-28s | %(funcName)s:%(lineno)d | %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

_configured = False


def configure_logging() -> None:
    """Install console (and optionally file) handlers on the root logger."""
    global _configured
    if _configured:
        return

    level = getattr(logging, settings.log_level.upper(), logging.INFO)

    root = logging.getLogger()
    root.setLevel(level)
    for handler in root.handlers[:]:
        root.removeHandler(handler)

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(level)
    console.setFormatter(logging.Formatter(CONSOLE_FORMAT, datefmt=DATE_FORMAT))
    root.addHandler(console)

    if settings.log_to_file:
        log_dir = Path(REPO_ROOT) / "backend" / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            log_dir / "darkstate.log",
            maxBytes=10_000_000,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(logging.Formatter(FILE_FORMAT, datefmt=DATE_FORMAT))
        root.addHandler(file_handler)

    # Third-party libraries are chatty at DEBUG; keep them at WARNING.
    for noisy in ("neo4j", "botocore", "boto3", "urllib3", "pymongo", "passlib"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    _configured = True


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced logger (`darkstate.<name>`)."""
    return logging.getLogger(name if name.startswith("darkstate") else f"darkstate.{name}")
