import json
import boto3
from botocore.config import Config
from concurrent.futures import ThreadPoolExecutor, as_completed
from app.graph.graph_builder import GraphBuilder
from app.parsers.policy_parser import parse_policy, extract_resource_names
from app.parsers.escalation_registry import get_method
from app.config import USE_REAL_AWS, LOCALSTACK_URL, AWS_REGION


class CloudCollector:

    def __init__(self, use_real_aws: bool = None, aws_access_key_id: str = None,
                 aws_secret_access_key: str = None, aws_region: str = None,
                 aws_role_arn: str = None):
        # Allow per-instance override; fall back to config default
        real = USE_REAL_AWS if use_real_aws is None else use_real_aws
        region = aws_region or AWS_REGION

        if real:
            if aws_role_arn:
                # Cross-account role assumption via STS
                sts_kwargs = dict(
                    region_name=region,
                    config=Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 2}),
                )
                if aws_access_key_id and aws_secret_access_key:
                    sts_kwargs["aws_access_key_id"] = aws_access_key_id
                    sts_kwargs["aws_secret_access_key"] = aws_secret_access_key
                sts = boto3.client("sts", **sts_kwargs)
                assumed = sts.assume_role(
                    RoleArn=aws_role_arn,
                    RoleSessionName="DarkStateScan",
                    DurationSeconds=3600,
                )
                creds = assumed["Credentials"]
                self.iam = boto3.client(
                    "iam",
                    aws_access_key_id=creds["AccessKeyId"],
                    aws_secret_access_key=creds["SecretAccessKey"],
                    aws_session_token=creds["SessionToken"],
                    region_name=region,
                    config=Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 2}),
                )
            elif aws_access_key_id and aws_secret_access_key:
                # Explicit per-tenant credentials
                self.iam = boto3.client(
                    "iam",
                    aws_access_key_id=aws_access_key_id,
                    aws_secret_access_key=aws_secret_access_key,
                    region_name=region,
                    config=Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 2}),
                )
            else:
                # Real AWS — boto3 picks up credentials from environment variables
                # (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY) or ~/.aws/credentials.
                # Never hardcode keys here.
                self.iam = boto3.client(
                    "iam",
                    region_name=region,
                    config=Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 2})
                )
        else:
            # LocalStack — fixed test credentials, local endpoint
            self.iam = boto3.client(
                "iam",
                endpoint_url=LOCALSTACK_URL,
                aws_access_key_id="test",
                aws_secret_access_key="test",
                region_name=AWS_REGION,
                config=Config(connect_timeout=2, read_timeout=2, retries={"max_attempts": 0})
            )
        self.graph = GraphBuilder()

    # ── Node collection (paginated) ────────────────────────────────────────────

    def list_users(self, scenario_name=None):
        """Paginated list of all IAM users."""
        users = []
        paginator = self.iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page.get("Users", []):
                name = user["UserName"]
                users.append(name)
                self.graph.create_user_node(name, scenario_name)
        return users

    def list_roles(self, scenario_name=None):
        """
        Paginated list of all IAM roles.
        Returns list of (role_name, trust_doc) tuples — the trust doc comes
        free from list_roles so we don't need a separate get_role() call later.
        """
        roles = []
        paginator = self.iam.get_paginator("list_roles")
        for page in paginator.paginate():
            for role in page.get("Roles", []):
                name      = role["RoleName"]
                trust_doc = role.get("AssumeRolePolicyDocument", {})
                if isinstance(trust_doc, str):
                    try:
                        trust_doc = json.loads(trust_doc)
                    except Exception:
                        trust_doc = {}
                roles.append((name, trust_doc))
                self.graph.create_role_node(name, scenario_name)
        return roles

    # ── Trust policy → CAN_ASSUME edges ───────────────────────────────────────

    def collect_trust_policies(self, roles: list, scenario_name=None, user_names: list = None):
        """
        Parse trust policy from each (role_name, trust_doc) tuple — no extra
        get_role() API calls needed since list_roles() already returns the doc.
        """
        edges = []
        role_names = [r[0] for r in roles]
        all_known  = set(role_names) | set(user_names or [])

        for role_name, trust_doc in roles:
            for stmt in trust_doc.get("Statement", []):
                if stmt.get("Effect") != "Allow":
                    continue
                action = stmt.get("Action", "")
                if isinstance(action, list):
                    action = " ".join(action)
                if "sts:assumerole" not in action.lower():
                    continue

                for p in _flatten_principal(stmt.get("Principal", {})):
                    source = _extract_name_from_arn(p)
                    if source and source in all_known:
                        self.graph.create_relationship(source, role_name, scenario_name)
                        edges.append((source, role_name))

        return edges

    # ── Role policies → CAN_ESCALATE + HAS_ACCESS edges (parallel) ────────────

    def collect_policies(self, roles: list, user_names: list, scenario_name=None):
        """
        Fetch all policies for every principal in parallel using a thread pool,
        then process escalation + access edges sequentially (Neo4j writes must
        be single-threaded to avoid driver conflicts).
        """
        role_names           = [r[0] for r in roles]
        all_known_principals = set(role_names) | set(user_names)
        summary              = {"escalation_edges": [], "access_edges": []}

        # ── Step 1: fetch all policy docs in parallel ──────────────────────────
        principal_docs = {}  # principal → list[policy_doc]

        def fetch(principal):
            if principal in role_names:
                return principal, self._get_all_policies_for_role(principal)
            return principal, self._get_all_policies_for_user(principal)

        with ThreadPoolExecutor(max_workers=10) as pool:
            futures = {pool.submit(fetch, p): p for p in all_known_principals}
            for future in as_completed(futures):
                try:
                    principal, docs = future.result()
                    principal_docs[principal] = docs
                except Exception:
                    principal_docs[futures[future]] = []

        # ── Step 2: process docs and write to Neo4j (sequential) ──────────────
        for principal, policy_docs in principal_docs.items():
            principal_permissions = set()

            for policy_doc in policy_docs:
                result = parse_policy(policy_doc)
                for stmt in policy_doc.get("Statement", []):
                    if stmt.get("Effect") != "Allow":
                        continue
                    actions = stmt.get("Action", [])
                    if isinstance(actions, str):
                        actions = [actions]
                    principal_permissions.update(a.lower() for a in actions)

                # CAN_ESCALATE edges
                for method in result.get("escalation_methods", []):
                    method_id = method["method_id"]
                    meta      = get_method(method_id)
                    if not meta:
                        continue
                    for target in self._resolve_escalation_targets(principal, method, all_known_principals):
                        self.graph.create_escalation_edge(
                            source=principal, target=target,
                            method_id=method_id,
                            method_name=meta.get("name", method["name"]),
                            permissions=meta.get("permissions", method.get("permissions_found", [])),
                            severity=method["severity"],
                            effort_score=meta.get("effort_score", 3),
                            scenario_name=scenario_name,
                        )
                        summary["escalation_edges"].append({
                            "from": principal, "to": target,
                            "method_id": method_id, "method_name": meta.get("name"),
                        })

                # HAS_ACCESS edges
                for arn in extract_resource_names(policy_doc):
                    resource_name = _extract_name_from_arn(arn) or arn
                    resource_type = _infer_resource_type(arn)
                    self.graph.create_resource_node(resource_name, resource_type, scenario_name)
                    if scenario_name:
                        self.graph.link_to_scenario(scenario_name, resource_name)
                    self.graph.create_access_relationship(principal, resource_name, scenario_name)
                    summary["access_edges"].append({"from": principal, "to": resource_name})

            if principal_permissions:
                if principal in role_names:
                    self.graph.create_role_node(principal, scenario_name,
                                                allowed_permissions=list(principal_permissions))
                else:
                    self.graph.create_user_node(principal, scenario_name,
                                                allowed_permissions=list(principal_permissions))

        return summary

    # ── Full pipeline ──────────────────────────────────────────────────────────

    def collect_and_build(self, scenario_name=None):
        """
        Full IAM collection pipeline:
          1. List all users  → User nodes
          2. List all roles  → Role nodes
          3. Parse trust policies → CAN_ASSUME edges
          4. Parse role policies  → CAN_ESCALATE edges + HAS_ACCESS edges + Resource nodes

        Returns a summary of everything built.
        """
        if scenario_name:
            self.graph.create_scenario_node(scenario_name)

        users = self.list_users(scenario_name)
        roles = self.list_roles(scenario_name)   # list of (name, trust_doc) tuples
        role_names = [r[0] for r in roles]

        if scenario_name:
            for name in users + role_names:
                self.graph.link_to_scenario(scenario_name, name)

        assume_edges  = self.collect_trust_policies(roles, scenario_name, user_names=users)
        policy_result = self.collect_policies(roles, users, scenario_name)

        return {
            "users":             len(users),
            "roles":             len(role_names),
            "can_assume_edges":  len(assume_edges),
            "can_escalate_edges": len(policy_result["escalation_edges"]),
            "has_access_edges":  len(policy_result["access_edges"]),
            "escalation_details": policy_result["escalation_edges"],
        }

    # ── Internals ──────────────────────────────────────────────────────────────

    def _get_all_policies_for_role(self, role_name: str) -> list:
        """
        Return a list of policy documents (dicts) for a role —
        both inline policies and attached managed policies.
        """
        docs = []

        # Inline policies
        try:
            inline = self.iam.list_role_policies(RoleName=role_name)
            for policy_name in inline.get("PolicyNames", []):
                resp = self.iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)
                doc  = resp.get("PolicyDocument", {})
                if isinstance(doc, str):
                    doc = json.loads(doc)
                docs.append(doc)
        except Exception:
            pass

        # Attached managed policies
        try:
            attached = self.iam.list_attached_role_policies(RoleName=role_name)
            for p in attached.get("AttachedPolicies", []):
                arn     = p["PolicyArn"]
                policy  = self.iam.get_policy(PolicyArn=arn)
                version = policy["Policy"]["DefaultVersionId"]
                pv      = self.iam.get_policy_version(PolicyArn=arn, VersionId=version)
                doc     = pv["PolicyVersion"].get("Document", {})
                if isinstance(doc, str):
                    doc = json.loads(doc)
                docs.append(doc)
        except Exception:
            pass

        return docs

    def _get_all_policies_for_user(self, user_name: str) -> list:
        """
        Return a list of policy documents (dicts) for a user —
        inline policies + attached managed policies + all group policies.

        Group policies are the most commonly missed permission source in real
        AWS accounts. Without them, effective permissions are underestimated.
        """
        docs = []

        # Inline policies
        try:
            inline = self.iam.list_user_policies(UserName=user_name)
            for policy_name in inline.get("PolicyNames", []):
                resp = self.iam.get_user_policy(UserName=user_name, PolicyName=policy_name)
                doc  = resp.get("PolicyDocument", {})
                if isinstance(doc, str):
                    doc = json.loads(doc)
                docs.append(doc)
        except Exception:
            pass

        # Attached managed policies
        try:
            attached = self.iam.list_attached_user_policies(UserName=user_name)
            for p in attached.get("AttachedPolicies", []):
                arn     = p["PolicyArn"]
                policy  = self.iam.get_policy(PolicyArn=arn)
                version = policy["Policy"]["DefaultVersionId"]
                pv      = self.iam.get_policy_version(PolicyArn=arn, VersionId=version)
                doc     = pv["PolicyVersion"].get("Document", {})
                if isinstance(doc, str):
                    doc = json.loads(doc)
                docs.append(doc)
        except Exception:
            pass

        # Group policies — permissions inherited through IAM group membership
        docs.extend(self._get_all_policies_for_user_groups(user_name))

        return docs

    def _get_all_policies_for_user_groups(self, user_name: str) -> list:
        """
        Return policy documents from every IAM group the user belongs to.
        Covers both inline group policies and attached managed group policies.
        """
        docs = []

        try:
            groups_resp = self.iam.list_groups_for_user(UserName=user_name)
        except Exception:
            return docs

        for group in groups_resp.get("Groups", []):
            group_name = group["GroupName"]

            # Inline group policies
            try:
                inline = self.iam.list_group_policies(GroupName=group_name)
                for policy_name in inline.get("PolicyNames", []):
                    resp = self.iam.get_group_policy(GroupName=group_name, PolicyName=policy_name)
                    doc  = resp.get("PolicyDocument", {})
                    if isinstance(doc, str):
                        doc = json.loads(doc)
                    docs.append(doc)
            except Exception:
                pass

            # Attached managed group policies
            try:
                attached = self.iam.list_attached_group_policies(GroupName=group_name)
                for p in attached.get("AttachedPolicies", []):
                    arn     = p["PolicyArn"]
                    policy  = self.iam.get_policy(PolicyArn=arn)
                    version = policy["Policy"]["DefaultVersionId"]
                    pv      = self.iam.get_policy_version(PolicyArn=arn, VersionId=version)
                    doc     = pv["PolicyVersion"].get("Document", {})
                    if isinstance(doc, str):
                        doc = json.loads(doc)
                    docs.append(doc)
            except Exception:
                pass

        return docs

    def _resolve_escalation_targets(
        self, role_name: str, method_result: dict, all_role_names: set
    ) -> list:
        """
        Determine the target role(s) for a detected escalation method.

        Strategy:
        1. If iam:passrole is one of the permissions found, look at the
           resource ARNs bound to that action — the role name embedded in
           the ARN is the escalation target.
        2. If the resource is "*" or there is no PassRole, default to
           "AdminRole" as the implied escalation target.
        3. Always deduplicate and only return roles that exist in the graph.
        """
        targets = []
        perms   = [p.lower() for p in method_result.get("permissions_found", [])]

        if "iam:passrole" in perms:
            for arn in method_result.get("resources", []):
                if arn == "*":
                    # PassRole on * — target every high-privilege role we know about
                    high_priv = [r for r in all_role_names if _is_high_privilege_role(r)]
                    targets.extend(high_priv)
                else:
                    extracted = _extract_name_from_arn(arn)
                    if extracted and extracted in all_role_names:
                        targets.append(extracted)

        if not targets:
            # Non-PassRole methods (iam:CreatePolicyVersion, iam:AttachRolePolicy, etc.)
            # implicitly target AdminRole — that's what the attacker gains in the end.
            targets.append("AdminRole")

        # Never create a self-loop
        return list(dict.fromkeys(t for t in targets if t != role_name))


# ── Module-level helpers ───────────────────────────────────────────────────────

def _flatten_principal(principal) -> list:
    """Flatten any Principal value into a list of ARN strings."""
    if principal == "*":
        return ["*"]
    if isinstance(principal, str):
        return [principal]
    if isinstance(principal, list):
        return principal
    if isinstance(principal, dict):
        result = []
        for v in principal.values():
            if isinstance(v, list):
                result.extend(v)
            else:
                result.append(v)
        return result
    return []


def _extract_name_from_arn(arn: str) -> str:
    """
    Extract the short name from an ARN or return the input if it's already a name.
    arn:aws:iam::123456789012:role/AdminRole → AdminRole
    arn:aws:iam::123456789012:user/DevUser  → DevUser
    DevUser                                  → DevUser
    """
    if not arn or arn == "*":
        return None
    if arn.startswith("arn:"):
        return arn.split("/")[-1]
    return arn


def _infer_resource_type(arn: str) -> str:
    """Infer AWS resource type from an ARN string."""
    arn_lower = arn.lower()
    if ":s3:"       in arn_lower or arn_lower.startswith("arn:aws:s3"):
        return "S3Bucket"
    if ":lambda:"   in arn_lower:
        return "Lambda"
    if ":dynamodb:" in arn_lower:
        return "DynamoDB"
    if ":secretsmanager:" in arn_lower:
        return "SecretsManager"
    if ":ec2:"      in arn_lower:
        return "EC2Instance"
    if ":sagemaker:" in arn_lower:
        return "SageMakerNotebook"
    if ":glue:"     in arn_lower:
        return "GlueEndpoint"
    if ":cloudformation:" in arn_lower:
        return "CFNStack"
    if ":iam:"      in arn_lower:
        return "IAMResource"
    return "Resource"


def _is_high_privilege_role(role_name: str) -> bool:
    """Heuristic: role names containing these keywords are likely high-privilege."""
    keywords = {"admin", "root", "power", "superadmin", "fullaccess", "mighty"}
    return any(kw in role_name.lower() for kw in keywords)
