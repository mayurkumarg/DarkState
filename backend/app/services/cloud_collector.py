"""
IAM collection: read an account's identities and policies, build the graph.

Works identically against LocalStack and real AWS — only the boto3 client
construction differs, so the reasoning layer never learns which it is talking
to. LocalStack is the Phase 1 default.

Pipeline
    1. List users, roles, and their trust documents (paginated).
    2. Fetch every attached, inline, and group-inherited policy in parallel.
    3. Derive CAN_ASSUME edges from trust policies.
    4. Derive CAN_ESCALATE edges by running each policy through the parser.
    5. Derive HAS_ACCESS edges and Resource nodes from policy resource ARNs.
    6. Write the result to Neo4j in bulk.

Reads are parallel because they are IO-bound on the AWS API; writes are
collected and flushed in batches at the end, which turned scenario ingestion
from one round trip per edge into a handful of round trips overall.
"""

import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.core.config import settings
from app.core.errors import CloudProviderError
from app.graph.builder import graph_builder
from app.graph.model import NodeType
from app.parsers.escalation_registry import get_method
from app.parsers.policy_parser import extract_resource_names, parse_policy

logger = logging.getLogger("darkstate.services.cloud")

POLICY_FETCH_WORKERS = 10

#: Role-name keywords that mark a plausible target when a policy grants
#: iam:PassRole on "*" and we cannot resolve a specific role from the ARN.
_HIGH_PRIVILEGE_HINTS = ("admin", "root", "power", "superadmin", "fullaccess")

#: Access keys older than this are reported by the credential hygiene rule.
ACCESS_KEY_MAX_AGE_DAYS = 90


class CloudCollector:
    """Collects IAM state from LocalStack or AWS and builds the attack graph."""

    def __init__(
        self,
        use_real_aws: bool | None = None,
        aws_access_key_id: str | None = None,
        aws_secret_access_key: str | None = None,
        aws_region: str | None = None,
        aws_role_arn: str | None = None,
    ):
        self.use_real_aws = settings.use_real_aws if use_real_aws is None else use_real_aws
        self.region = aws_region or settings.aws_default_region
        self.iam = self._build_client(aws_access_key_id, aws_secret_access_key, aws_role_arn)
        #: "" means "looked up and unavailable", None means "not looked up yet".
        self._cached_account_id: str | None = None

    # ── Client construction ───────────────────────────────────────────────────

    def _build_client(self, key_id: str | None, secret: str | None, role_arn: str | None):
        if not self.use_real_aws:
            # LocalStack accepts any credentials; short timeouts keep a stopped
            # container from hanging a request.
            return boto3.client(
                "iam",
                endpoint_url=settings.localstack_url,
                aws_access_key_id="test",
                aws_secret_access_key="test",
                region_name=self.region,
                config=Config(connect_timeout=3, read_timeout=5, retries={"max_attempts": 1}),
            )

        client_config = Config(
            connect_timeout=5, read_timeout=15, retries={"max_attempts": 3, "mode": "standard"}
        )

        if role_arn:
            return self._assume_role_client(key_id, secret, role_arn, client_config)

        kwargs = {"region_name": self.region, "config": client_config}
        if key_id and secret:
            kwargs.update(aws_access_key_id=key_id, aws_secret_access_key=secret)
        # Otherwise boto3 resolves credentials from the environment or instance
        # role — never hardcode them here.
        return boto3.client("iam", **kwargs)

    def _assume_role_client(self, key_id, secret, role_arn, client_config):
        """Build an IAM client using credentials from a cross-account role."""
        sts_kwargs = {"region_name": self.region, "config": client_config}
        if key_id and secret:
            sts_kwargs.update(aws_access_key_id=key_id, aws_secret_access_key=secret)

        try:
            assumed = boto3.client("sts", **sts_kwargs).assume_role(
                RoleArn=role_arn, RoleSessionName="DarkStateScan", DurationSeconds=3600
            )
        except (ClientError, BotoCoreError) as exc:
            raise CloudProviderError(f"Could not assume {role_arn}: {exc}") from exc

        credentials = assumed["Credentials"]
        return boto3.client(
            "iam",
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
            region_name=self.region,
            config=client_config,
        )

    # ── Connectivity ──────────────────────────────────────────────────────────

    def check_connection(self) -> dict:
        """Verify the IAM endpoint answers, for the health endpoint and setup UI."""
        try:
            self.iam.list_users(MaxItems=1)
            return {
                "reachable": True,
                "mode": "aws" if self.use_real_aws else "localstack",
                "endpoint": None if self.use_real_aws else settings.localstack_url,
            }
        except (ClientError, BotoCoreError) as exc:
            return {
                "reachable": False,
                "mode": "aws" if self.use_real_aws else "localstack",
                "endpoint": None if self.use_real_aws else settings.localstack_url,
                "error": str(exc),
            }

    # ── Discovery ─────────────────────────────────────────────────────────────

    def list_users(self) -> list[str]:
        """Every IAM user name, following pagination."""
        try:
            return [
                user["UserName"]
                for page in self.iam.get_paginator("list_users").paginate()
                for user in page.get("Users", [])
            ]
        except (ClientError, BotoCoreError) as exc:
            raise CloudProviderError(f"Could not list IAM users: {exc}") from exc

    def list_roles(self) -> list[tuple[str, dict]]:
        """
        Every IAM role with its trust document.

        list_roles already returns AssumeRolePolicyDocument, so no follow-up
        get_role call is needed — that alone removes one API call per role.
        """
        roles = []
        try:
            for page in self.iam.get_paginator("list_roles").paginate():
                for role in page.get("Roles", []):
                    roles.append((role["RoleName"], _as_document(role.get("AssumeRolePolicyDocument"))))
        except (ClientError, BotoCoreError) as exc:
            raise CloudProviderError(f"Could not list IAM roles: {exc}") from exc

        return roles

    # ── Full pipeline ─────────────────────────────────────────────────────────

    def collect_and_build(self, scenario_name: str) -> dict:
        """Collect the account's IAM state and write it into the graph."""
        logger.info(
            "Collecting IAM state into scenario '%s' (%s)",
            scenario_name,
            "aws" if self.use_real_aws else "localstack",
        )

        users = self.list_users()
        roles = self.list_roles()
        role_names = [name for name, _ in roles]
        principals = set(users) | set(role_names)

        if not principals:
            raise CloudProviderError(
                "The IAM endpoint returned no users or roles. "
                "For LocalStack, seed it first with: python scripts/seed_localstack.py"
            )

        policies = self._fetch_all_policies(users, role_names)

        assume_edges = self._trust_edges(roles, principals)
        escalation_edges, access_edges, resources, permissions = self._policy_edges(
            policies, principals, role_names
        )

        metadata = self._collect_account_metadata(users, roles, policies)

        # ── Write ─────────────────────────────────────────────────────────────
        # Replace the scenario rather than merging into it. A merge leaves
        # behind every entity that has since been deleted in the source account,
        # and the analysis then reports findings on identities that no longer
        # exist — which destroys trust in the tool faster than missing a finding
        # would. The graph is derived data, so rebuilding costs nothing.
        graph_builder.delete_scenario(scenario_name)
        graph_builder.create_scenario(scenario_name, metadata)

        nodes = [
            {"name": name, "type": NodeType.USER, "permissions": sorted(permissions.get(name, ()))}
            for name in users
        ]
        nodes += [
            {"name": name, "type": NodeType.ROLE, "permissions": sorted(permissions.get(name, ()))}
            for name in role_names
        ]
        nodes += [
            {"name": name, "type": NodeType.RESOURCE, "resource_type": resource_type}
            for name, resource_type in resources.items()
        ]

        graph_builder.upsert_nodes(nodes, scenario_name)
        graph_builder.create_assume_edges(assume_edges, scenario_name)
        graph_builder.create_escalation_edges(escalation_edges, scenario_name)
        graph_builder.create_access_edges(access_edges, scenario_name)

        summary = {
            "scenario_name": scenario_name,
            "source": "aws" if self.use_real_aws else "localstack",
            "users": len(users),
            "roles": len(role_names),
            "resources": len(resources),
            "can_assume_edges": len(assume_edges),
            "can_escalate_edges": len(escalation_edges),
            "has_access_edges": len(access_edges),
            "escalation_details": escalation_edges[:50],
            "metadata_collected": sorted(key for key, value in metadata.items() if value),
        }

        logger.info("Collection complete: %s", {k: v for k, v in summary.items() if k != "escalation_details"})
        return summary

    # ── Account metadata for the findings engine ──────────────────────────────

    def _collect_account_metadata(
        self,
        users: list[str],
        roles: list[tuple[str, dict]],
        policies: dict[str, list[dict]],
    ) -> dict:
        """
        Gather the account facts that findings need but the graph cannot hold.

        MFA registration, access key age, and the password policy are properties
        of an identity, not relationships between identities, so they have no
        natural node or edge representation.

        Every lookup degrades independently: LocalStack implements only part of
        the IAM surface, and a permission gap in a real account should cost one
        detection rather than the whole assessment. A rule whose evidence is
        missing simply produces no findings.
        """
        metadata: dict = {
            "collected_at": datetime.now(UTC).isoformat(),
            "console_users_without_mfa": [],
            "stale_access_keys": [],
            "users_with_multiple_keys": [],
            "users_with_direct_policies": [],
            "roles_trusting_wildcard": [],
            "cross_account_trusts": [],
            "service_linked_roles": [],
            "password_policy": None,
            "unavailable": [],
        }

        self._collect_credential_metadata(users, metadata)
        self._collect_trust_metadata(roles, metadata)
        self._collect_password_policy(metadata)

        # A user holding policies without group membership is a direct attachment.
        for user in users:
            if policies.get(user) and not self._user_groups(user):
                metadata["users_with_direct_policies"].append(user)

        return metadata

    def _collect_credential_metadata(self, users: list[str], metadata: dict) -> None:
        """MFA registration and access key age, per user."""
        now = datetime.now(UTC)

        for user in users:
            try:
                mfa = self.iam.list_mfa_devices(UserName=user).get("MFADevices", [])
            except (ClientError, BotoCoreError):
                mfa = None

            if mfa is not None and not mfa and self._has_console_access(user):
                metadata["console_users_without_mfa"].append(user)

            try:
                keys = self.iam.list_access_keys(UserName=user).get("AccessKeyMetadata", [])
            except (ClientError, BotoCoreError):
                continue

            active = [key for key in keys if key.get("Status") == "Active"]
            if len(active) > 1:
                metadata["users_with_multiple_keys"].append(user)

            for key in active:
                created = key.get("CreateDate")
                if not created:
                    continue
                age = (now - created).days
                if age >= ACCESS_KEY_MAX_AGE_DAYS:
                    metadata["stale_access_keys"].append(
                        {"user": user, "key_id": key.get("AccessKeyId", ""), "age_days": age}
                    )

    def _has_console_access(self, user: str) -> bool:
        """Whether the user has a console login profile."""
        try:
            self.iam.get_login_profile(UserName=user)
            return True
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                return False
            # Cannot tell — do not manufacture a finding from a permission gap.
            return False
        except BotoCoreError:
            return False

    def _collect_trust_metadata(self, roles: list[tuple[str, dict]], metadata: dict) -> None:
        """Wildcard and cross-account trust relationships."""
        own_account = self._account_id()

        for role_name, trust_document in roles:
            if role_name.startswith("AWSServiceRoleFor"):
                metadata["service_linked_roles"].append(role_name)

            for statement in _statements(trust_document):
                if statement.get("Effect") != "Allow":
                    continue

                for principal in _flatten_principal(statement.get("Principal")):
                    if principal == "*":
                        metadata["roles_trusting_wildcard"].append(role_name)
                        continue

                    account = _account_from_arn(principal)
                    if account and own_account and account != own_account:
                        metadata["cross_account_trusts"].append(
                            {"role": role_name, "account": account, "principal": principal}
                        )

        metadata["roles_trusting_wildcard"] = sorted(set(metadata["roles_trusting_wildcard"]))

    def _collect_password_policy(self, metadata: dict) -> None:
        try:
            metadata["password_policy"] = self.iam.get_account_password_policy()["PasswordPolicy"]
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "NoSuchEntity":
                # No policy set at all is itself the weakest possible state.
                metadata["password_policy"] = {"MinimumPasswordLength": 0}
            else:
                metadata["unavailable"].append("password_policy")
        except BotoCoreError:
            metadata["unavailable"].append("password_policy")

    def _account_id(self) -> str | None:
        """The account being scanned, used to classify trust as cross-account."""
        if self._cached_account_id is not None:
            return self._cached_account_id or None

        try:
            arn = self.iam.list_users(MaxItems=1).get("Users", [{}])[0].get("Arn", "")
            self._cached_account_id = _account_from_arn(arn) or ""
        except (ClientError, BotoCoreError, IndexError, KeyError):
            self._cached_account_id = ""

        return self._cached_account_id or None

    def _user_groups(self, user: str) -> list:
        try:
            return self.iam.list_groups_for_user(UserName=user).get("Groups", [])
        except (ClientError, BotoCoreError):
            return []

    # ── Trust policies -> CAN_ASSUME ──────────────────────────────────────────

    def _trust_edges(self, roles: list[tuple[str, dict]], principals: set[str]) -> list[tuple[str, str]]:
        """Derive who can assume each role from its trust policy."""
        edges = []

        for role_name, trust_document in roles:
            for statement in _statements(trust_document):
                if statement.get("Effect") != "Allow":
                    continue

                actions = _as_list(statement.get("Action"))
                if not any("sts:assumerole" in action.lower() for action in actions):
                    continue

                for principal_arn in _flatten_principal(statement.get("Principal")):
                    source = _name_from_arn(principal_arn)
                    # Only wire up principals that exist in this account; an ARN
                    # pointing elsewhere is a cross-account grant we cannot resolve.
                    if source and source in principals and source != role_name:
                        edges.append((source, role_name))

        return sorted(set(edges))

    # ── Policies -> CAN_ESCALATE / HAS_ACCESS ─────────────────────────────────

    def _fetch_all_policies(self, users: list[str], roles: list[str]) -> dict[str, list[dict]]:
        """Fetch every principal's policy documents in parallel."""
        results: dict[str, list[dict]] = {}
        role_set = set(roles)

        def fetch(principal: str) -> tuple[str, list[dict]]:
            if principal in role_set:
                return principal, self._role_policies(principal)
            return principal, self._user_policies(principal)

        with ThreadPoolExecutor(max_workers=POLICY_FETCH_WORKERS) as pool:
            futures = {pool.submit(fetch, name): name for name in set(users) | role_set}
            for future in as_completed(futures):
                principal = futures[future]
                try:
                    principal, documents = future.result()
                    results[principal] = documents
                except Exception as exc:
                    # One unreadable principal must not abort the whole scan;
                    # it is reported and the rest of the account still gets built.
                    logger.warning("Could not read policies for %s: %s", principal, exc)
                    results[principal] = []

        return results

    def _policy_edges(
        self,
        policies: dict[str, list[dict]],
        principals: set[str],
        role_names: list[str],
    ):
        """Turn policy documents into escalation edges, access edges, and resources."""
        escalation_edges: list[dict] = []
        access_edges: set[tuple[str, str]] = set()
        resources: dict[str, str] = {}
        permissions: dict[str, set[str]] = {}

        for principal, documents in policies.items():
            granted: set[str] = set()

            for document in documents:
                for statement in _statements(document):
                    if statement.get("Effect") == "Allow":
                        granted.update(action.lower() for action in _as_list(statement.get("Action")))

                analysis = parse_policy(document)

                for method in analysis.get("escalation_methods", []):
                    meta = get_method(method["method_id"])
                    if not meta:
                        continue

                    for target in self._escalation_targets(principal, method, set(role_names)):
                        escalation_edges.append(
                            {
                                "from": principal,
                                "to": target,
                                "method_id": method["method_id"],
                                "method_name": meta["name"],
                                "permissions": meta["permissions"],
                                "severity": method.get("severity", meta["severity"]),
                                "effort_score": meta["effort_score"],
                            }
                        )

                for arn in extract_resource_names(document):
                    name = _name_from_arn(arn)
                    if not name or name in principals:
                        continue
                    resources[name] = _resource_type(arn)
                    access_edges.add((principal, name))

            if granted:
                permissions[principal] = granted

        # Deduplicate escalation edges on (source, target, method)
        seen = set()
        unique_edges = []
        for edge in escalation_edges:
            key = (edge["from"], edge["to"], edge["method_id"])
            if key not in seen:
                seen.add(key)
                unique_edges.append(edge)

        return unique_edges, sorted(access_edges), resources, permissions

    def _escalation_targets(self, principal: str, method: dict, role_names: set[str]) -> list[str]:
        """
        Resolve which role a detected escalation actually leads to.

        With iam:PassRole the target is named in the resource ARN. On a wildcard
        resource, or for techniques that grant admin outright (CreatePolicyVersion,
        AttachRolePolicy), the attacker ends up at whichever privileged roles the
        account has — so those are the targets.
        """
        found = method.get("permissions_found", [])
        targets: list[str] = []

        if any("passrole" in permission.lower() for permission in found):
            for arn in method.get("resources", []):
                if arn == "*":
                    targets.extend(
                        role for role in role_names
                        if any(hint in role.lower() for hint in _HIGH_PRIVILEGE_HINTS)
                    )
                else:
                    name = _name_from_arn(arn)
                    if name in role_names:
                        targets.append(name)

        if not targets:
            targets = [
                role for role in role_names
                if any(hint in role.lower() for hint in _HIGH_PRIVILEGE_HINTS)
            ]

        return sorted({target for target in targets if target != principal})

    # ── Policy retrieval ──────────────────────────────────────────────────────

    def _role_policies(self, role_name: str) -> list[dict]:
        documents = self._inline_policies(
            self.iam.list_role_policies, self.iam.get_role_policy, RoleName=role_name
        )
        documents += self._managed_policies(self.iam.list_attached_role_policies, RoleName=role_name)
        return documents

    def _user_policies(self, user_name: str) -> list[dict]:
        documents = self._inline_policies(
            self.iam.list_user_policies, self.iam.get_user_policy, UserName=user_name
        )
        documents += self._managed_policies(self.iam.list_attached_user_policies, UserName=user_name)
        # Group-inherited permissions are the most commonly missed source in
        # real accounts; omitting them understates effective privilege.
        documents += self._group_policies(user_name)
        return documents

    def _group_policies(self, user_name: str) -> list[dict]:
        documents = []
        try:
            groups = self.iam.list_groups_for_user(UserName=user_name).get("Groups", [])
        except (ClientError, BotoCoreError) as exc:
            logger.debug("Could not list groups for %s: %s", user_name, exc)
            return documents

        for group in groups:
            name = group["GroupName"]
            documents += self._inline_policies(
                self.iam.list_group_policies, self.iam.get_group_policy, GroupName=name
            )
            documents += self._managed_policies(self.iam.list_attached_group_policies, GroupName=name)

        return documents

    def _inline_policies(self, list_call, get_call, **kwargs) -> list[dict]:
        documents = []
        try:
            for policy_name in list_call(**kwargs).get("PolicyNames", []):
                response = get_call(PolicyName=policy_name, **kwargs)
                documents.append(_as_document(response.get("PolicyDocument")))
        except (ClientError, BotoCoreError) as exc:
            logger.debug("Could not read inline policies for %s: %s", kwargs, exc)

        return [document for document in documents if document]

    def _managed_policies(self, list_call, **kwargs) -> list[dict]:
        documents = []
        try:
            for policy in list_call(**kwargs).get("AttachedPolicies", []):
                arn = policy["PolicyArn"]
                version = self.iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
                document = self.iam.get_policy_version(PolicyArn=arn, VersionId=version)
                documents.append(_as_document(document["PolicyVersion"].get("Document")))
        except (ClientError, BotoCoreError) as exc:
            logger.debug("Could not read managed policies for %s: %s", kwargs, exc)

        return [document for document in documents if document]


# ── Module helpers ────────────────────────────────────────────────────────────

def _as_document(value) -> dict:
    """Normalise a policy document that may arrive as a dict or a JSON string."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return {}
    return {}


def _statements(document: dict) -> list[dict]:
    """Return a policy's statements, tolerating the single-object form."""
    statement = (document or {}).get("Statement", [])
    if isinstance(statement, dict):
        return [statement]
    return [item for item in statement if isinstance(item, dict)]


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [item for item in value if isinstance(item, str)]


def _flatten_principal(principal) -> list[str]:
    """Flatten any Principal form into a flat list of ARN strings."""
    if principal is None:
        return []
    if isinstance(principal, str):
        return [principal]
    if isinstance(principal, list):
        return [item for item in principal if isinstance(item, str)]
    if isinstance(principal, dict):
        flattened = []
        for value in principal.values():
            flattened.extend(_as_list(value) if not isinstance(value, str) else [value])
        return flattened
    return []


def _name_from_arn(arn: str | None) -> str | None:
    """
    Extract the resource name from an ARN, or pass a bare name through.

        arn:aws:iam::123456789012:role/AdminRole            -> AdminRole
        arn:aws:iam::123456789012:role/team/DeployRole      -> DeployRole
        arn:aws:s3:::prod-bucket/data/*                     -> prod-bucket
        arn:aws:secretsmanager:us-east-1:123:secret:db-pw   -> db-pw
        arn:aws:lambda:us-east-1:123:function:auth:PROD     -> auth
        DevUser                                             -> DevUser

    The resource segment of an ARN has no single grammar — it is
    `name`, `type/name`, or `type:name` depending on the service, and which
    segment holds the name differs too. S3 puts the bucket first and the object
    key after it; IAM puts an optional path before the name; Lambda may append a
    version or alias. Handling those per service is the only way to get a
    correct answer, and getting it wrong is not visible in the output — the
    resource is simply missing from the graph.
    """
    if not arn or arn == "*":
        return None

    if not arn.startswith("arn:"):
        return arn

    parts = arn.split(":", 5)
    if len(parts) < 6:
        return None

    service, resource = parts[2], parts[5]
    if not resource:
        return None

    if service == "s3":
        # bucket/key/path -> the bucket is the resource worth modelling;
        # mapping every object key to its own node would be meaningless.
        name = resource.split("/")[0]
    elif service == "lambda":
        # function:name, function:name:version, or function:name:alias
        segments = resource.split(":")
        name = segments[1] if len(segments) > 1 else segments[0]
    elif "/" in resource:
        # type/name, or type/path/.../name for IAM — the name is last.
        name = resource.rsplit("/", 1)[1]
    elif ":" in resource:
        # type:name, as used by Secrets Manager, SNS, SQS.
        name = resource.split(":", 1)[1]
    else:
        name = resource

    # Policies commonly end a resource in a wildcard, and Secrets Manager
    # appends a random suffix that the policy matches with one.
    return name.rstrip("*").strip("/") or None


def _account_from_arn(arn: str | None) -> str | None:
    """
    Pull the 12-digit account id out of an ARN.

        arn:aws:iam::123456789012:role/Admin -> 123456789012
    """
    if not arn or not arn.startswith("arn:"):
        return None

    parts = arn.split(":")
    return parts[4] if len(parts) > 4 and parts[4] else None


def _resource_type(arn: str) -> str:
    """Infer the AWS service type from an ARN."""
    lowered = arn.lower()
    for marker, label in (
        (":s3:", "S3Bucket"),
        (":lambda:", "Lambda"),
        (":dynamodb:", "DynamoDB"),
        (":secretsmanager:", "SecretsManager"),
        (":ec2:", "EC2Instance"),
        (":sagemaker:", "SageMakerNotebook"),
        (":glue:", "GlueEndpoint"),
        (":cloudformation:", "CFNStack"),
        (":rds:", "RDSInstance"),
        (":kms:", "KMSKey"),
        (":iam:", "IAMResource"),
    ):
        if marker in lowered:
            return label

    return "Resource"
