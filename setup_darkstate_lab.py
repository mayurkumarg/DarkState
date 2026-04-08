"""
DarkState Lab Setup - Cross-platform (Mac/Windows/Linux)
Creates DevUser, SupportRole, AdminRole in LocalStack IAM.
"""
import boto3
from botocore.config import Config
from botocore.exceptions import EndpointConnectionError, ClientError

cfg = Config(connect_timeout=5, read_timeout=5, retries={"max_attempts": 0})

iam = boto3.client(
    "iam",
    endpoint_url="http://localhost:4566",
    aws_access_key_id="test",
    aws_secret_access_key="test",
    region_name="us-east-1",
    config=cfg
)

TRUST_POLICY = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}'

print("==========================================")
print("  Setting up DarkState Test Cloud")
print("==========================================\n")

try:
    iam.create_user(UserName="DevUser")
    print("[OK] Created IAM User: DevUser")
except ClientError as e:
    if "EntityAlreadyExists" in str(e):
        print("[SKIP] DevUser already exists")
    else:
        print(f"[ERROR] DevUser: {e}")
except EndpointConnectionError:
    print("[ERROR] Cannot connect to LocalStack at localhost:4566 - is it running?")
    exit(1)

for role in ["SupportRole", "AdminRole"]:
    try:
        iam.create_role(RoleName=role, AssumeRolePolicyDocument=TRUST_POLICY)
        print(f"[OK] Created IAM Role: {role}")
    except ClientError as e:
        if "EntityAlreadyExists" in str(e):
            print(f"[SKIP] {role} already exists")
        else:
            print(f"[ERROR] {role}: {e}")

print("\n==========================================")
print("  Setup Complete")
print("==========================================")
