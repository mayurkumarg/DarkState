import json
import boto3
from botocore.config import Config
from app.graph.graph_builder import GraphBuilder
from app.parsers.policy_parser import parse_policy, extract_resource_names
from app.parsers.escalation_registry import get_method


class CloudCollector:

    def __init__(self):
        self.iam = boto3.client(
            "iam",
            endpoint_url="http://localhost:4566",
            aws_access_key_id="test",
            aws_secret_access_key="test",
            region_name="us-east-1",
            config=Config(connect_timeout=2, read_timeout=2, retries={"max_attempts": 0})
        )
        self.graph = GraphBuilder()

    # ── Node collection ────────────────────────────────────────────────────────

    def list_users(self, scenario_name=None):
        response = self.iam.list_users()
        users = []
        for user in response.get("Users", []):
            name = user["UserName"]
            users.append(name)
            self.graph.create_user_node(name, scenario_name)
        return users

    def list_roles(self, scenario_name=None):
        response = self.iam.list_roles()
        roles = []
        for role in response.get("Roles", []):
            name = role["RoleName"]
            roles.append(name)
            self.graph.create_role_node(name, scenario_name)
        return roles

    # ── Trust policy → CAN_ASSUME edges ───────────────────────────────────────

    def collect_trust_policies(self, role_names: list, scenario_name=None):
        """
        For each role, parse its AssumeRolePolicyDocument (trust policy).
        Every principal that is allowed to call sts:AssumeRole on this role
        gets a CAN_ASSUME edge pointing TO the role.

        Returns a list of (source, target) tuples created.
        """
        edges = []
        all_known = set(role_names)

        for role_name in role_names:
            try:
                resp = self.iam.get_role(RoleName=role_name)
                trust_doc = resp["Role"]["AssumeRolePolicyDocument"]
            except Exception:
                continue

            if isinstance(trust_doc, str):
                try:
                    trust_doc = json.loads(trust_doc)
                except Exception:
                    continue

            for stmt in trust_doc.get("Statement", []):
                if stmt.get("Effect") != "Allow":
                    continue
                action = stmt.get("Action", "")
                if isinstance(action, list):
                    action = " ".join(action)
                if "sts:AssumeRole" not in action and "sts:assumerole" not in action.lower():
                    continue

                principal = stmt.get("Principal", {})
                principals = _flatten_principal(principal)

                for p in principals:
                    source = _extract_name_from_arn(p)
                    if source and source in all_known:
                        self.graph.create_relationship(source, role_name, scenario_name)
                        edges.append((source, role_name))

        return edges

    # ── Role policies → CAN_ESCALATE + HAS_ACCESS edges ───────────────────────

    def collect_role_policies(self, role_names: list, scenario_name=None):
        """
        For each role, collect all inline and attached managed policies.
        Parse each policy document with parse_policy().

        For every detected escalation method:
          - Determine the target role (from iam:PassRole resources if available,
            otherwise default to AdminRole)
          - Create a CAN_ESCALATE edge with full method metadata

        For every concrete resource ARN in the policy:
          - Create a Resource node
          - Create a HAS_ACCESS edge from this role to the resource

        Returns a summary dict of edges created.
        """
        all_known_roles = set(role_names)
        summary = {"escalation_edges": [], "access_edges": []}

        for role_name in role_names:
            policy_docs = self._get_all_policies_for_role(role_name)

            # Collect all effective permissions this role holds across all its policies
            role_permissions = set()

            for policy_doc in policy_docs:
                result = parse_policy(policy_doc)
                for stmt in policy_doc.get("Statement", []):
                    if stmt.get("Effect") != "Allow":
                        continue
                    actions = stmt.get("Action", [])
                    if isinstance(actions, str):
                        actions = [actions]
                    role_permissions.update(a.lower() for a in actions if a != "*")

                # ── CAN_ESCALATE edges ─────────────────────────────────────
                for method in result.get("escalation_methods", []):
                    method_id   = method["method_id"]
                    meta        = get_method(method_id)
                    if not meta:
                        continue

                    targets = self._resolve_escalation_targets(
                        role_name, method, all_known_roles
                    )

                    for target in targets:
                        self.graph.create_escalation_edge(
                            source=role_name,
                            target=target,
                            method_id=method_id,
                            method_name=meta.get("name", method["name"]),
                            permissions=meta.get("permissions", method.get("permissions_found", [])),
                            severity=method["severity"],
                            effort_score=meta.get("effort_score", 3),
                            scenario_name=scenario_name,
                        )
                        summary["escalation_edges"].append({
                            "from": role_name, "to": target,
                            "method_id": method_id, "method_name": meta.get("name"),
                        })

                # ── HAS_ACCESS edges ───────────────────────────────────────
                resource_arns = extract_resource_names(policy_doc)
                for arn in resource_arns:
                    resource_name = _extract_name_from_arn(arn) or arn
                    resource_type = _infer_resource_type(arn)
                    self.graph.create_resource_node(resource_name, resource_type, scenario_name)
                    if scenario_name:
                        self.graph.link_to_scenario(scenario_name, resource_name)
                    self.graph.create_access_relationship(role_name, resource_name, scenario_name)
                    summary["access_edges"].append({"from": role_name, "to": resource_name})

            # Store effective permissions on the role node so attack path query can verify
            if role_permissions:
                self.graph.create_role_node(
                    role_name, scenario_name,
                    allowed_permissions=list(role_permissions)
                )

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
        roles = self.list_roles(scenario_name)

        if scenario_name:
            for name in users + roles:
                self.graph.link_to_scenario(scenario_name, name)

        assume_edges  = self.collect_trust_policies(roles, scenario_name)
        policy_result = self.collect_role_policies(roles, scenario_name)

        return {
            "users":             len(users),
            "roles":             len(roles),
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
            if "AdminRole" in all_role_names:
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
    keywords = {"admin", "root", "power", "superadmin", "fullaccess"}
    return any(kw in role_name.lower() for kw in keywords)
