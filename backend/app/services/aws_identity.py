"""
AWS credential verification via STS.

Kept out of the auth router so the route stays a thin adapter and the boto3
error-to-message mapping is testable on its own.
"""

import logging

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from app.core.errors import ValidationError

logger = logging.getLogger("darkstate.services.aws_identity")

#: STS error codes mapped to messages that tell the user what to actually fix.
_ERROR_MESSAGES = {
    "InvalidClientTokenId": "The AWS Access Key ID is not valid.",
    "AuthFailure": "The AWS Access Key ID is not valid.",
    "SignatureDoesNotMatch": "The AWS Secret Access Key is not valid.",
    "AccessDenied": (
        "The credentials are valid but lack sts:GetCallerIdentity permission, "
        "so DarkState cannot confirm which account they belong to."
    ),
    "ExpiredToken": "These credentials have expired.",
}


def verify_credentials(
    access_key_id: str,
    secret_access_key: str,
    region: str = "us-east-1",
    role_arn: str = "",
) -> dict:
    """
    Confirm credentials work and return the identity they resolve to.

    Raises ValidationError (400) with an actionable message on any failure.
    """
    session = boto3.Session(
        aws_access_key_id=access_key_id,
        aws_secret_access_key=secret_access_key,
        region_name=region,
    )

    try:
        sts = session.client("sts")
        identity = _assume_and_identify(sts, role_arn, region) if role_arn else sts.get_caller_identity()
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        message = _ERROR_MESSAGES.get(code)
        if message is None:
            message = f"AWS rejected the credentials: {exc.response.get('Error', {}).get('Message', code)}"
        raise ValidationError(message) from exc
    except NoCredentialsError as exc:
        raise ValidationError("No AWS credentials were provided.") from exc
    except BotoCoreError as exc:
        logger.warning("AWS connectivity failure during credential check: %s", exc)
        raise ValidationError(f"Could not reach AWS STS: {exc}") from exc

    return {
        "account_id": identity.get("Account", ""),
        "arn": identity.get("Arn", ""),
        "user_id": identity.get("UserId", ""),
    }


def _assume_and_identify(sts, role_arn: str, region: str) -> dict:
    """Assume a role and return the identity of the assumed session."""
    try:
        assumed = sts.assume_role(
            RoleArn=role_arn, RoleSessionName="DarkStateValidation", DurationSeconds=900
        )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("AccessDenied", "InvalidClientTokenId"):
            raise ValidationError(
                f"Cannot assume {role_arn}. Check the Role ARN and that its trust policy "
                f"allows this principal."
            ) from exc
        raise

    credentials = assumed["Credentials"]
    assumed_session = boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
        region_name=region,
    )
    return assumed_session.client("sts").get_caller_identity()
