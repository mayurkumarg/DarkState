"""Authentication and AWS connection request/response models."""

from pydantic import BaseModel, Field


class SignupRequest(BaseModel):
    email: str = Field(..., max_length=320, examples=["analyst@example.com"])
    password: str = Field(..., min_length=8, max_length=1024)
    name: str = Field("", max_length=120)


class LoginRequest(BaseModel):
    email: str = Field(..., max_length=320)
    password: str = Field(..., max_length=1024)


class UserProfile(BaseModel):
    user_id: str
    email: str
    name: str = ""
    tenant_id: str
    aws_configured: bool = False
    aws_region: str = "us-east-1"
    aws_account_id: str = ""
    aws_identity_arn: str = ""
    aws_profile_name: str = ""


class AuthResponse(BaseModel):
    token: str
    user: UserProfile


class AWSCredentialsRequest(BaseModel):
    """
    Credentials for a real AWS account.

    Only needed when pointing DarkState at AWS instead of LocalStack. The
    secret access key is encrypted before storage and never returned.
    """

    aws_access_key_id: str = Field(..., min_length=16, max_length=128)
    aws_secret_access_key: str = Field(..., min_length=8, max_length=256)
    aws_region: str = Field("us-east-1", max_length=32)
    aws_role_arn: str = Field("", max_length=2048)
    profile_name: str = Field("", max_length=120)
