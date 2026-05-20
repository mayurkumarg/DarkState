from datetime import datetime, timedelta
from typing import Optional
from fastapi import APIRouter, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from jose import jwt, JWTError
from bson import ObjectId
import uuid
import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointResolutionError

from app.database.mongo_connection import get_mongo_db
from app.config import JWT_SECRET, JWT_ALGORITHM, JWT_EXPIRE_HOURS

router  = APIRouter()
bearer  = HTTPBearer(auto_error=False)
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")


# ── Pydantic models ────────────────────────────────────────────────────────────

class SignupRequest(BaseModel):
    email: str
    password: str
    name: str = ""

class LoginRequest(BaseModel):
    email: str
    password: str

class AWSCredentialsRequest(BaseModel):
    aws_access_key_id:     str
    aws_secret_access_key: str
    aws_region:            str = "us-east-1"
    aws_role_arn:          str = ""
    profile_name:          str = ""   # friendly label e.g. "Production", "clean-env-admin"


# ── Helpers ────────────────────────────────────────────────────────────────────

def _make_token(user_id: str, tenant_id: str) -> str:
    expire = datetime.utcnow() + timedelta(hours=JWT_EXPIRE_HOURS)
    return jwt.encode(
        {"sub": user_id, "tenant_id": tenant_id, "exp": expire},
        JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    if not credentials:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return {"user_id": payload["sub"], "tenant_id": payload["tenant_id"]}
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


# ── Routes ─────────────────────────────────────────────────────────────────────

@router.post("/auth/signup")
def signup(data: SignupRequest):
    db = get_mongo_db()
    if db.users.find_one({"email": data.email.lower()}):
        raise HTTPException(status_code=400, detail="Email already registered")

    tenant_id = str(uuid.uuid4())
    user_id   = str(ObjectId())
    db.users.insert_one({
        "_id":           user_id,
        "email":         data.email.lower(),
        "name":          data.name,
        "password_hash": pwd_ctx.hash(data.password),
        "tenant_id":     tenant_id,
        "created_at":    datetime.utcnow(),
        "aws_configured": False,
    })

    token = _make_token(user_id, tenant_id)
    return {"token": token, "tenant_id": tenant_id, "email": data.email, "name": data.name}


@router.post("/auth/login")
def login(data: LoginRequest):
    db   = get_mongo_db()
    user = db.users.find_one({"email": data.email.lower()})
    if not user or not pwd_ctx.verify(data.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    token = _make_token(str(user["_id"]), user["tenant_id"])
    return {
        "token":     token,
        "tenant_id": user["tenant_id"],
        "email":     user["email"],
        "name":      user.get("name", ""),
        "aws_configured": user.get("aws_configured", False),
    }


@router.get("/auth/me")
def me(current_user: dict = Depends(get_current_user)):
    db   = get_mongo_db()
    user = db.users.find_one({"_id": current_user["user_id"]})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # Mask the access key — show only first 4 chars
    raw_key = user.get("aws_access_key_id", "")
    masked_key = (raw_key[:4] + "••••••••••••••••") if len(raw_key) >= 4 else ""

    # Resolve profile_name from the active connection
    active_id   = user.get("active_connection_id", "")
    connections = user.get("aws_connections", [])
    active_conn = next((c for c in connections if c["id"] == active_id), None)
    profile_name = (active_conn or {}).get("profile_name") or user.get("aws_account_id", "")

    return {
        "user_id":            str(user["_id"]),
        "email":              user["email"],
        "name":               user.get("name", ""),
        "tenant_id":          user["tenant_id"],
        "aws_configured":     user.get("aws_configured", False),
        "aws_region":         user.get("aws_region", "us-east-1"),
        "aws_account_id":     user.get("aws_account_id", ""),
        "aws_identity_arn":   user.get("aws_identity_arn", ""),
        "aws_access_key_id":  masked_key,
        "aws_role_arn":       user.get("aws_role_arn", ""),
        "aws_profile_name":   profile_name,
    }


def _validate_aws_credentials(key_id: str, secret: str, region: str, role_arn: str) -> dict:
    """
    Call STS GetCallerIdentity to verify credentials are valid.
    For cross-account role, also attempt sts:AssumeRole.
    Returns caller identity dict on success, raises HTTPException on failure.
    """
    try:
        session = boto3.Session(
            aws_access_key_id=key_id or None,
            aws_secret_access_key=secret or None,
            region_name=region,
        )
        sts = session.client("sts")

        if role_arn:
            # Cross-account role: try to assume it
            try:
                assumed = sts.assume_role(
                    RoleArn=role_arn,
                    RoleSessionName="DarkStateValidation",
                    DurationSeconds=900,
                )
                creds = assumed["Credentials"]
                # Verify the assumed role works
                assumed_session = boto3.Session(
                    aws_access_key_id=creds["AccessKeyId"],
                    aws_secret_access_key=creds["SecretAccessKey"],
                    aws_session_token=creds["SessionToken"],
                    region_name=region,
                )
                identity = assumed_session.client("sts").get_caller_identity()
            except ClientError as e:
                code = e.response["Error"]["Code"]
                if code in ("AccessDenied", "InvalidClientTokenId"):
                    raise HTTPException(status_code=400, detail="Cannot assume the specified role — check the Role ARN and trust policy.")
                raise HTTPException(status_code=400, detail=f"Role assumption failed: {e.response['Error']['Message']}")
        else:
            identity = sts.get_caller_identity()

        return {
            "account_id": identity.get("Account"),
            "arn":        identity.get("Arn"),
            "user_id":    identity.get("UserId"),
        }

    except HTTPException:
        raise
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("InvalidClientTokenId", "AuthFailure"):
            raise HTTPException(status_code=400, detail="Invalid AWS Access Key ID — the key does not exist.")
        if code == "SignatureDoesNotMatch":
            raise HTTPException(status_code=400, detail="Invalid AWS Secret Access Key — signature mismatch.")
        if code == "AccessDenied":
            raise HTTPException(status_code=400, detail="Access denied — credentials are valid but lack sts:GetCallerIdentity permission.")
        raise HTTPException(status_code=400, detail=f"AWS error: {e.response['Error']['Message']}")
    except NoCredentialsError:
        raise HTTPException(status_code=400, detail="No credentials provided.")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Could not validate AWS credentials: {str(e)}")


def _mask_key(key: str) -> str:
    return (key[:4] + "••••••••••••••••") if len(key) >= 4 else ""

def _connection_summary(conn: dict) -> dict:
    """Return a safe (no secret) summary of a saved connection."""
    return {
        "id":               conn["id"],
        "profile_name":     conn.get("profile_name") or conn.get("aws_account_id", ""),
        "aws_account_id":   conn.get("aws_account_id", ""),
        "aws_identity_arn": conn.get("aws_identity_arn", ""),
        "aws_region":       conn.get("aws_region", "us-east-1"),
        "aws_access_key_id": _mask_key(conn.get("aws_access_key_id", "")),
        "aws_role_arn":     conn.get("aws_role_arn", ""),
        "created_at":       conn.get("created_at", ""),
    }


# ── List all saved connections ─────────────────────────────────────────────────
@router.get("/auth/aws-connections")
def list_aws_connections(current_user: dict = Depends(get_current_user)):
    db   = get_mongo_db()
    user = db.users.find_one({"_id": current_user["user_id"]})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    connections = user.get("aws_connections", [])
    active_id   = user.get("active_connection_id", "")

    return {
        "connections": [_connection_summary(c) for c in connections],
        "active_id":   active_id,
        "aws_configured": bool(connections and active_id),
    }


# ── Add a new connection (validates via STS first) ─────────────────────────────
@router.post("/auth/aws-credentials")
def save_aws_credentials(
    data: AWSCredentialsRequest,
    current_user: dict = Depends(get_current_user),
):
    """Validate credentials via AWS STS, save as a new connection profile."""
    identity = _validate_aws_credentials(
        key_id=data.aws_access_key_id,
        secret=data.aws_secret_access_key,
        region=data.aws_region,
        role_arn=data.aws_role_arn,
    )

    db   = get_mongo_db()
    user = db.users.find_one({"_id": current_user["user_id"]})
    connections = user.get("aws_connections", [])

    # If this account_id already exists, update it instead of duplicating
    conn_id = None
    for c in connections:
        if c.get("aws_account_id") == identity["account_id"]:
            conn_id = c["id"]
            c.update({
                "aws_access_key_id":     data.aws_access_key_id,
                "aws_secret_access_key": data.aws_secret_access_key,
                "aws_region":            data.aws_region,
                "aws_role_arn":          data.aws_role_arn,
                "aws_identity_arn":      identity["arn"],
                "profile_name":          data.profile_name or identity["account_id"],
            })
            break

    if not conn_id:
        conn_id = str(uuid.uuid4())
        connections.append({
            "id":                    conn_id,
            "profile_name":          data.profile_name or identity["account_id"],
            "aws_access_key_id":     data.aws_access_key_id,
            "aws_secret_access_key": data.aws_secret_access_key,
            "aws_region":            data.aws_region,
            "aws_role_arn":          data.aws_role_arn,
            "aws_account_id":        identity["account_id"],
            "aws_identity_arn":      identity["arn"],
            "created_at":            datetime.utcnow().isoformat(),
        })

    db.users.update_one(
        {"_id": current_user["user_id"]},
        {"$set": {
            "aws_connections":      connections,
            "active_connection_id": conn_id,
            "aws_configured":       True,
            # keep flat fields in sync for backwards compatibility
            "aws_access_key_id":     data.aws_access_key_id,
            "aws_secret_access_key": data.aws_secret_access_key,
            "aws_region":            data.aws_region,
            "aws_role_arn":          data.aws_role_arn,
            "aws_account_id":        identity["account_id"],
            "aws_identity_arn":      identity["arn"],
        }},
    )
    return {
        "status":         "verified and saved",
        "aws_configured": True,
        "connection_id":  conn_id,
        "account_id":     identity["account_id"],
        "arn":            identity["arn"],
        "profile_name":   data.profile_name or identity["account_id"],
    }


# ── Switch active connection ───────────────────────────────────────────────────
@router.post("/auth/aws-connections/{connection_id}/activate")
def activate_connection(connection_id: str, current_user: dict = Depends(get_current_user)):
    db   = get_mongo_db()
    user = db.users.find_one({"_id": current_user["user_id"]})
    connections = user.get("aws_connections", [])

    target = next((c for c in connections if c["id"] == connection_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Connection not found")

    db.users.update_one(
        {"_id": current_user["user_id"]},
        {"$set": {
            "active_connection_id":  connection_id,
            "aws_access_key_id":     target["aws_access_key_id"],
            "aws_secret_access_key": target["aws_secret_access_key"],
            "aws_region":            target["aws_region"],
            "aws_role_arn":          target.get("aws_role_arn", ""),
            "aws_account_id":        target["aws_account_id"],
            "aws_identity_arn":      target["aws_identity_arn"],
            "aws_configured":        True,
        }},
    )
    return {
        "status":       "switched",
        "active_id":    connection_id,
        "profile_name": target.get("profile_name", target["aws_account_id"]),
        "account_id":   target["aws_account_id"],
    }


# ── Delete a saved connection ──────────────────────────────────────────────────
@router.delete("/auth/aws-connections/{connection_id}")
def delete_connection(connection_id: str, current_user: dict = Depends(get_current_user)):
    db   = get_mongo_db()
    user = db.users.find_one({"_id": current_user["user_id"]})
    connections = [c for c in user.get("aws_connections", []) if c["id"] != connection_id]

    active_id = user.get("active_connection_id", "")
    if active_id == connection_id:
        active_id = connections[0]["id"] if connections else ""

    aws_configured = bool(connections)
    update = {"aws_connections": connections, "active_connection_id": active_id, "aws_configured": aws_configured}

    if connections and active_id:
        active = next((c for c in connections if c["id"] == active_id), connections[0])
        update.update({
            "aws_access_key_id":     active["aws_access_key_id"],
            "aws_secret_access_key": active["aws_secret_access_key"],
            "aws_region":            active["aws_region"],
            "aws_account_id":        active["aws_account_id"],
            "aws_identity_arn":      active["aws_identity_arn"],
        })
    else:
        update.update({"aws_account_id": "", "aws_identity_arn": ""})

    db.users.update_one({"_id": current_user["user_id"]}, {"$set": update})
    return {"status": "deleted", "remaining": len(connections), "active_id": active_id}


@router.delete("/auth/aws-credentials")
def remove_all_aws_credentials(current_user: dict = Depends(get_current_user)):
    """Remove ALL saved connections."""
    db = get_mongo_db()
    db.users.update_one(
        {"_id": current_user["user_id"]},
        {"$set": {"aws_connections": [], "active_connection_id": "", "aws_configured": False},
         "$unset": {"aws_access_key_id": "", "aws_secret_access_key": "", "aws_role_arn": ""}},
    )
    return {"status": "all AWS credentials removed"}
