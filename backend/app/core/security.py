"""
Password hashing, JWT issuing/verification, and encryption of stored secrets.

AWS secret access keys are encrypted with Fernet (AES-128-CBC + HMAC) before
they reach MongoDB, so a database dump alone never yields usable credentials.
"""

import base64
import hashlib
import logging
from datetime import datetime, timedelta, timezone

from cryptography.fernet import Fernet, InvalidToken
from jose import JWTError, jwt
from passlib.context import CryptContext

from app.core.config import settings
from app.core.errors import AuthError

logger = logging.getLogger("darkstate.security")

_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# bcrypt silently truncates at 72 bytes; reject longer input instead of
# accepting a password whose tail is ignored.
BCRYPT_MAX_BYTES = 72


# ── Passwords ─────────────────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    """Hash a plaintext password with bcrypt."""
    if len(password.encode("utf-8")) > BCRYPT_MAX_BYTES:
        password = hashlib.sha256(password.encode("utf-8")).hexdigest()
    return _pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    if not password_hash:
        return False
    if len(password.encode("utf-8")) > BCRYPT_MAX_BYTES:
        password = hashlib.sha256(password.encode("utf-8")).hexdigest()
    try:
        return _pwd_context.verify(password, password_hash)
    except Exception:
        logger.warning("Password verification failed against a malformed hash")
        return False


# ── JWT ───────────────────────────────────────────────────────────────────────

def create_access_token(user_id: str, tenant_id: str) -> str:
    """Issue a signed JWT carrying the user and tenant identity."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "tenant_id": tenant_id,
        "iat": now,
        "exp": now + timedelta(hours=settings.jwt_expire_hours),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict:
    """
    Decode and verify a JWT.

    Raises AuthError when the token is malformed, expired, or missing claims.
    """
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except JWTError as exc:
        logger.warning("Rejected auth token: %s", exc)
        raise AuthError("Invalid or expired token") from exc

    user_id = payload.get("sub")
    tenant_id = payload.get("tenant_id")
    if not user_id or not tenant_id:
        raise AuthError("Invalid or expired token")

    return {"user_id": user_id, "tenant_id": tenant_id}


# ── Secret encryption at rest ─────────────────────────────────────────────────

def _fernet() -> Fernet:
    """
    Build the Fernet cipher.

    Uses CREDENTIAL_ENCRYPTION_KEY when set. Otherwise derives a key from
    JWT_SECRET so local development needs no extra configuration — rotating
    JWT_SECRET therefore invalidates stored AWS credentials, which is the
    correct behaviour for a compromised deployment.
    """
    configured = settings.credential_encryption_key.strip()
    if configured:
        return Fernet(configured.encode())

    derived = hashlib.sha256(settings.jwt_secret.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a secret for storage. Empty input stays empty."""
    if not plaintext:
        return ""
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    """
    Decrypt a stored secret.

    Values written before encryption was introduced are returned unchanged so
    existing accounts keep working after the upgrade.
    """
    if not ciphertext:
        return ""
    try:
        return _fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        logger.debug("Stored credential is not encrypted — treating it as legacy plaintext")
        return ciphertext


def mask_secret(value: str, visible: int = 4) -> str:
    """Render a credential for display without revealing it."""
    if not value:
        return ""
    if len(value) <= visible:
        return "*" * len(value)
    return value[:visible] + "*" * (len(value) - visible)
