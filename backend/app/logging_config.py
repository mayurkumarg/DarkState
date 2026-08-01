"""
Production-grade logging configuration for DarkState backend.
Provides structured logging with different levels per module.
"""

import logging
import logging.handlers
import os
from datetime import datetime

# Log directory
LOG_DIR = os.path.join(os.path.dirname(__file__), "..", "logs")
os.makedirs(LOG_DIR, exist_ok=True)

# Log file path
LOG_FILE = os.path.join(LOG_DIR, f"darkstate_{datetime.now().strftime('%Y%m%d')}.log")

# Configure root logger
root_logger = logging.getLogger()
root_logger.setLevel(logging.DEBUG)

# Remove existing handlers to avoid duplicates
for handler in root_logger.handlers[:]:
    root_logger.removeHandler(handler)

# Create formatters
detailed_formatter = logging.Formatter(
    "%(asctime)s | %(name)-30s | %(levelname)-8s | %(funcName)s:%(lineno)d | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)

simple_formatter = logging.Formatter(
    "%(asctime)s | %(levelname)-8s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)

# File handler (detailed, all levels)
file_handler = logging.handlers.RotatingFileHandler(
    LOG_FILE,
    maxBytes=10_000_000,  # 10MB
    backupCount=5
)
file_handler.setLevel(logging.DEBUG)
file_handler.setFormatter(detailed_formatter)
root_logger.addHandler(file_handler)

# Console handler (simple, info and above)
console_handler = logging.StreamHandler()
console_handler.setLevel(logging.INFO)
console_handler.setFormatter(simple_formatter)
root_logger.addHandler(console_handler)

# Create module-specific loggers
def get_logger(module_name: str) -> logging.Logger:
    """Get a logger for a specific module."""
    logger = logging.getLogger(module_name)
    # Adjust level based on module
    if "database" in module_name or "neo4j" in module_name:
        logger.setLevel(logging.DEBUG)
    elif "analysis" in module_name:
        logger.setLevel(logging.DEBUG)
    else:
        logger.setLevel(logging.INFO)
    return logger


# Initialize loggers for main components
logger_db = get_logger("darkstate.database")
logger_api = get_logger("darkstate.api")
logger_analysis = get_logger("darkstate.analysis")
logger_services = get_logger("darkstate.services")
logger_cache = get_logger("darkstate.cache")

if __name__ == "__main__":
    logger_api.info("Logging system initialized at %s", LOG_FILE)
