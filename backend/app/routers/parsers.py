from fastapi import APIRouter
from app.parsers.policy_parser import parse_policy, extract_resource_names
from app.models.schemas import PolicyParseRequest

router = APIRouter()


@router.post("/parse-policy")
def parse_iam_policy(data: PolicyParseRequest):
    """
    Parse an IAM JSON policy document.
    Returns extracted statements, detected dangerous patterns, and overall risk level.

    Example request body:
    {
      "policy_document": {
        "Version": "2012-10-17",
        "Statement": [{
          "Effect": "Allow",
          "Action": ["sts:AssumeRole", "s3:GetObject"],
          "Resource": "*"
        }]
      }
    }
    """
    result = parse_policy(
        data.policy_document,
        permission_boundary=data.permission_boundary,
        scp=data.scp,
    )
    result["resource_names"] = extract_resource_names(data.policy_document)
    return result
