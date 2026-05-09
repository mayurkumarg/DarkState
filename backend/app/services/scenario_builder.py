import boto3
from botocore.config import Config
from app.graph.graph_builder import GraphBuilder
from app.parsers.escalation_registry import get_method


class ScenarioBuilder:

    def __init__(self):

        self.graph = GraphBuilder()

        self.iam = boto3.client(
            "iam",
            endpoint_url="http://localhost:4566",
            aws_access_key_id="test",
            aws_secret_access_key="test",
            region_name="us-east-1",
            config=Config(connect_timeout=2, read_timeout=2, retries={"max_attempts": 0})
        )


    def create_node(self, node_type, name, scenario_name=None):
        if node_type == "User":
            try:
                self.iam.create_user(UserName=name)
            except:
                pass
            self.graph.create_user_node(name, scenario_name)

        elif node_type == "Role":
            policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}'
            try:
                self.iam.create_role(RoleName=name, AssumeRolePolicyDocument=policy)
            except:
                pass
            self.graph.create_role_node(name, scenario_name)

        elif node_type == "Resource":
            # Resources are graph-only — no LocalStack equivalent
            resource_type = "Resource"
            self.graph.create_resource_node(name, resource_type, scenario_name)


    def create_relationship(self, source, target, rel_type="CAN_ASSUME"):
        scenario_name = getattr(self, "_current_scenario", None)
        if rel_type == "HAS_ACCESS":
            self.graph.create_access_relationship(source, target, scenario_name)
        else:
            self.graph.create_relationship(source, target, scenario_name)


    def build_scenario(self, scenario):
        scenario_name = scenario["scenario_name"]

        # 1. Create Scenario Node
        self.graph.create_scenario_node(scenario_name)

        # 2. Create Nodes
        for node in scenario["nodes"]:
            node_type = node["type"]
            perms = node.get("permissions") or None  # list of IAM actions this identity holds

            if node_type == "User":
                self.create_node("User", node["name"], scenario_name)
                self.graph.create_user_node(node["name"], scenario_name, allowed_permissions=perms)

            elif node_type == "Role":
                self.create_node("Role", node["name"], scenario_name)
                self.graph.create_role_node(node["name"], scenario_name, allowed_permissions=perms)

            elif node_type == "Resource":
                resource_type = node.get("resource_type", "Resource")
                self.graph.create_resource_node(node["name"], resource_type, scenario_name)

            self.graph.link_to_scenario(scenario_name, node["name"])

        # 3. Create Relationships (SCENARIO-SAFE)
        for rel in scenario["relationships"]:
            rel_type = rel.get("type", "CAN_ASSUME")
            if rel_type == "HAS_ACCESS":
                self.graph.create_access_relationship(rel["from"], rel["to"], scenario_name)
            elif rel_type == "CAN_ESCALATE" or rel.get("method_id"):
                method_id = rel.get("method_id", 0)
                meta = get_method(method_id)
                self.graph.create_escalation_edge(
                    source=rel["from"],
                    target=rel["to"],
                    method_id=method_id,
                    method_name=meta.get("name", "Unknown"),
                    permissions=meta.get("permissions", []),
                    severity=meta.get("severity", "UNKNOWN"),
                    effort_score=meta.get("effort_score", 3),
                    scenario_name=scenario_name,
                )
            else:
                self.graph.create_relationship(rel["from"], rel["to"], scenario_name)

        return {"status": "scenario built"}