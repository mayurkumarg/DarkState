"""
DarkState Lab Reset - Cross-platform (Mac/Windows/Linux)
Deletes DevUser, SupportRole, AdminRole from LocalStack IAM.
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

print("==========================================")
print("  Resetting DarkState Test Cloud")
print("==========================================\n")

try:
    iam.delete_user(UserName="DevUser")
    print("[OK] Deleted IAM User: DevUser")
except ClientError as e:
    if "NoSuchEntity" in str(e):
        print("[SKIP] DevUser does not exist")
    else:
        print(f"[ERROR] DevUser: {e}")
except EndpointConnectionError:
    print("[ERROR] Cannot connect to LocalStack at localhost:4566 - is it running?")
    exit(1)

for role in ["SupportRole", "AdminRole"]:
    try:
        iam.delete_role(RoleName=role)
        print(f"[OK] Deleted IAM Role: {role}")
    except ClientError as e:
        if "NoSuchEntity" in str(e):
            print(f"[SKIP] {role} does not exist")
        else:
            print(f"[ERROR] {role}: {e}")

print("\n==========================================")
print("  Reset Complete")
print("==========================================")
