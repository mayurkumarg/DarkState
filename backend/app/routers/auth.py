"""
Authentication router: signup, login, JWT validation, and AWS credential profiles.
"""

import logging
import uuid
from datetime import datetime, timedelta

import boto3
from bson import ObjectId
from botocore.exceptions import ClientError, NoCredentialsError
from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel

from app.config import JWT_ALGORITHM, JWT_EXPIRE_HOURS, JWT_SECRET
from app.database.mongo_connection import get_mongo_db
from app.validation import ValidationError, validate_non_empty_string

logger = logging.getLogger(__name__)

router = APIRouter(tags=["auth"])
bearer = HTTPBearer(auto_error=False)
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")


class SignupRequest(BaseModel):
    email: str
    password: str
    name: str = ""


class LoginRequest(BaseModel):
    email: str
    password: str


class AWSCredentialsRequest(BaseModel):
    aws_access_key_id: str
    aws_secret_access_key: str
    aws_region: str = "us-east-1"
    aws_role_arn: str = ""
    profile_name: str = ""


def _normalized_email(email: str) -> str:
    value = email.strip().lower()
    if "@" not in value:
        raise HTTPException(status_code=400, detail="Invalid email address")
    return value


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
        user_id = payload.get("sub")
        tenant_id = payload.get("tenant_id")
        if not user_id or not tenant_id:
            raise HTTPException(status_code=401, detail="Invalid or expired token")
        return {"user_id": user_id, "tenant_id": tenant_id}
    except JWTError as exc:
        logger.warning("Invalid auth token: %s", exc)
        raise HTTPException(status_code=401, detail="Invalid or expired token") from exc


def _mask_key(key: str) -> str:
    return f"{key[:4]}****************" if len(key) >= 4 else ""


def _connection_summary(conn: dict) -> dict:
    return {
        "id": conn["id"],
        "profile_name": conn.get("profile_name") or conn.get("aws_account_id", ""),
        "aws_account_id": conn.get("aws_account_id", ""),
        "aws_identity_arn": conn.get("aws_identity_arn", ""),
        "aws_region": conn.get("aws_region", "us-east-1"),
        "aws_access_key_id": _mask_key(conn.get("aws_access_key_id", "")),
        "aws_role_arn": conn.get("aws_role_arn", ""),
        "created_at": conn.get("created_at", ""),
    }


def _user_profile(user: dict) -> dict:
    active_id = user.get("active_connection_id", "")
    connections = user.get("aws_connections", [])
    active_conn = next((c for c in connections if c.get("id") == active_id), None)
    profile_name = (active_conn or {}).get("profile_name") or user.get("aws_account_id", "")

    return {
        "user_id": str(user["_id"]),
        "email": user["email"],
        "name": user.get("name", ""),
        "tenant_id": user["tenant_id"],
        "aws_configured": user.get("aws_configured", False),
        "aws_region": user.get("aws_region", "us-east-1"),
        "aws_account_id": user.get("aws_account_id", ""),
        "aws_identity_arn": user.get("aws_identity_arn", ""),
        "aws_access_key_id": _mask_key(user.get("aws_access_key_id", "")),
        "aws_role_arn": user.get("aws_role_arn", ""),
        "aws_profile_name": profile_name,
    }


def _validate_aws_credentials(key_id: str, secret: str, region: str, role_arn: str) -> dict:
    try:
        validate_non_empty_string(key_id, "aws_access_key_id")
        validate_non_empty_string(secret, "aws_secret_access_key")
        validate_non_empty_string(region, "aws_region")

        session = boto3.Session(
            aws_access_key_id=key_id or None,
            aws_secret_access_key=secret or None,
            region_name=region,
        )
        sts = session.client("sts")

        if role_arn:
            try:
                assumed = sts.assume_role(
                    RoleArn=role_arn,
                    RoleSessionName="DarkStateValidation",
                    DurationSeconds=900,
                )
                creds = assumed["Credentials"]
                assumed_session = boto3.Session(
                    aws_access_key_id=creds["AccessKeyId"],
                    aws_secret_access_key=creds["SecretAccessKey"],
                    aws_session_token=creds["SessionToken"],
                    region_name=region,
                )
                identity = assumed_session.client("sts").get_caller_identity()
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in ("AccessDenied", "InvalidClientTokenId"):
                    raise HTTPException(
                        status_code=400,
                        detail="Cannot assume the specified role. Check the Role ARN and trust policy.",
                    ) from exc
                raise HTTPException(
                    status_code=400,
                    detail=f"Role assumption failed: {exc.response['Error']['Message']}",
                ) from exc
        else:
            identity = sts.get_caller_identity()

        return {
            "account_id": identity.get("Account"),
            "arn": identity.get("Arn"),
            "user_id": identity.get("UserId"),
        }
    except HTTPException:
        raise
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("InvalidClientTokenId", "AuthFailure"):
            raise HTTPException(status_code=400, detail="Invalid AWS Access Key ID.") from exc
        if code == "SignatureDoesNotMatch":
            raise HTTPException(status_code=400, detail="Invalid AWS Secret Access Key.") from exc
        if code == "AccessDenied":
            raise HTTPException(
                status_code=400,
                detail="Access denied. Credentials are valid but lack sts:GetCallerIdentity permission.",
            ) from exc
        raise HTTPException(status_code=400, detail=f"AWS error: {exc.response['Error']['Message']}") from exc
    except NoCredentialsError as exc:
        raise HTTPException(status_code=400, detail="No credentials provided.") from exc
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unexpected error validating AWS credentials")
        raise HTTPException(status_code=500, detail="Internal server error") from exc


@router.post("/auth/signup")
def signup(data: SignupRequest):
    email = _normalized_email(data.email)
    db = get_mongo_db()

    if db.users.find_one({"email": email}):
        raise HTTPException(status_code=400, detail="Email already registered")

    tenant_id = str(uuid.uuid4())
    user_id = str(ObjectId())
    db.users.insert_one(
        {
            "_id": user_id,
            "email": email,
            "name": data.name.strip(),
            "password_hash": pwd_ctx.hash(data.password),
            "tenant_id": tenant_id,
            "created_at": datetime.utcnow(),
            "aws_configured": False,
        }
    )

    token = _make_token(user_id, tenant_id)
    logger.info("User registered: %s", email)
    return {"token": token, "tenant_id": tenant_id, "email": email, "name": data.name.strip()}


@router.post("/auth/login")
def login(data: LoginRequest):
    email = _normalized_email(data.email)
    db = get_mongo_db()
    user = db.users.find_one({"email": email})

    if not user or not pwd_ctx.verify(data.password, user.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    token = _make_token(str(user["_id"]), user["tenant_id"])
    logger.info("Login successful: %s", email)
    return {
        "token": token,
        "tenant_id": user["tenant_id"],
        "email": user["email"],
        "name": user.get("name", ""),
        "aws_configured": user.get("aws_configured", False),
    }


@router.get("/auth/me")
def me(current_user: dict = Depends(get_current_user)):
    db = get_mongo_db()
    user = db.users.find_one({"_id": current_user["user_id"]})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return _user_profile(user)


@router.get("/auth/aws-connections")
def list_aws_connections(current_user: dict = Depends(get_current_user)):
    db = get_mongo_db()
    user = db.users.find_one({"_id": current_user["user_id"]})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    connections = user.get("aws_connections", [])
    active_id = user.get("active_connection_id", "")
    return {
        "connections": [_connection_summary(c) for c in connections],
        "active_id": active_id,
        "aws_configured": bool(connections and active_id),
    }


@router.post("/auth/aws-credentials")
def save_aws_credentials(data: AWSCredentialsRequest, current_user: dict = Depends(get_current_user)):
    identity = _validate_aws_credentials(
        key_id=data.aws_access_key_id,
        secret=data.aws_secret_access_key,
        region=data.aws_region,
        role_arn=data.aws_role_arn,
    )

    db = get_mongo_db()
    user = db.users.find_one({"_id": current_user["user_id"]})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    connections = user.get("aws_connections", [])
    profile_name = data.profile_name.strip() or identity["account_id"]
    conn_id = None

    for conn in connections:
        if conn.get("aws_account_id") == identity["account_id"]:
            conn_id = conn["id"]
            conn.update(
                {
                    "aws_access_key_id": data.aws_access_key_id,
                    "aws_secret_access_key": data.aws_secret_access_key,
                    "aws_region": data.aws_region,
                    "aws_role_arn": data.aws_role_arn,
                    "aws_identity_arn": identity["arn"],
                    "profile_name": profile_name,
                }
            )
            break

    if not conn_id:
        conn_id = str(uuid.uuid4())
        connections.append(
            {
                "id": conn_id,
                "profile_name": profile_name,
                "aws_access_key_id": data.aws_access_key_id,
                "aws_secret_access_key": data.aws_secret_access_key,
                "aws_region": data.aws_region,
                "aws_role_arn": data.aws_role_arn,
                "aws_account_id": identity["account_id"],
                "aws_identity_arn": identity["arn"],
                "created_at": datetime.utcnow().isoformat(),
            }
        )

    db.users.update_one(
        {"_id": current_user["user_id"]},
        {
            "$set": {
                "aws_connections": connections,
                "active_connection_id": conn_id,
                "aws_configured": True,
                "aws_access_key_id": data.aws_access_key_id,
                "aws_secret_access_key": data.aws_secret_access_key,
                "aws_region": data.aws_region,
                "aws_role_arn": data.aws_role_arn,
                "aws_account_id": identity["account_id"],
                "aws_identity_arn": identity["arn"],
            }
        },
    )

    return {
        "status": "verified and saved",
        "aws_configured": True,
        "connection_id": conn_id,
        "account_id": identity["account_id"],
        "arn": identity["arn"],
        "profile_name": profile_name,
    }


@router.post("/auth/aws-connections/{connection_id}/activate")
def activate_connection(connection_id: str, current_user: dict = Depends(get_current_user)):
    db = get_mongo_db()
    user = db.users.find_one({"_id": current_user["user_id"]})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    target = next((c for c in user.get("aws_connections", []) if c.get("id") == connection_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Connection not found")

    db.users.update_one(
        {"_id": current_user["user_id"]},
        {
            "$set": {
                "active_connection_id": connection_id,
                "aws_access_key_id": target["aws_access_key_id"],
                "aws_secret_access_key": target["aws_secret_access_key"],
                "aws_region": target["aws_region"],
                "aws_role_arn": target.get("aws_role_arn", ""),
                "aws_account_id": target["aws_account_id"],
                "aws_identity_arn": target["aws_identity_arn"],
                "aws_configured": True,
            }
        },
    )
    return {
        "status": "switched",
        "active_id": connection_id,
        "profile_name": target.get("profile_name", target["aws_account_id"]),
        "account_id": target["aws_account_id"],
    }


@router.delete("/auth/aws-connections/{connection_id}")
def delete_connection(connection_id: str, current_user: dict = Depends(get_current_user)):
    db = get_mongo_db()
    user = db.users.find_one({"_id": current_user["user_id"]})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    connections = [c for c in user.get("aws_connections", []) if c.get("id") != connection_id]
    active_id = user.get("active_connection_id", "")
    if active_id == connection_id:
        active_id = connections[0]["id"] if connections else ""

    update = {
        "aws_connections": connections,
        "active_connection_id": active_id,
        "aws_configured": bool(connections),
    }

    if connections and active_id:
        active = next((c for c in connections if c.get("id") == active_id), connections[0])
        update.update(
            {
                "aws_access_key_id": active["aws_access_key_id"],
                "aws_secret_access_key": active["aws_secret_access_key"],
                "aws_region": active["aws_region"],
                "aws_role_arn": active.get("aws_role_arn", ""),
                "aws_account_id": active["aws_account_id"],
                "aws_identity_arn": active["aws_identity_arn"],
            }
        )
    else:
        update.update({"aws_account_id": "", "aws_identity_arn": "", "aws_role_arn": ""})

    db.users.update_one({"_id": current_user["user_id"]}, {"$set": update})
    return {"status": "deleted", "remaining": len(connections), "active_id": active_id}


@router.delete("/auth/aws-credentials")
def remove_all_aws_credentials(current_user: dict = Depends(get_current_user)):
    db = get_mongo_db()
    db.users.update_one(
        {"_id": current_user["user_id"]},
        {
            "$set": {"aws_connections": [], "active_connection_id": "", "aws_configured": False},
            "$unset": {"aws_access_key_id": "", "aws_secret_access_key": "", "aws_role_arn": ""},
        },
    )
    return {"status": "all AWS credentials removed"}
