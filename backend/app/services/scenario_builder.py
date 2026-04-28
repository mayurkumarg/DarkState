import boto3
from app.graph.graph_builder import GraphBuilder


class ScenarioBuilder:

    def __init__(self):

        self.graph = GraphBuilder()

        self.iam = boto3.client(
            "iam",
            endpoint_url="http://localhost:4566",
            aws_access_key_id="test",
            aws_secret_access_key="test",
            region_name="us-east-1"
        )


    def create_node(self, node_type, name):
        if node_type == "User":

            try:
                self.iam.create_user(UserName=name)
            except:
                pass

            # create user node scoped to scenario when available
            self.graph.create_user_node(name, getattr(self, "_current_scenario", None))


        elif node_type == "Role":

            policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}'

            try:
                self.iam.create_role(
                    RoleName=name,
                    AssumeRolePolicyDocument=policy
                )
            except:
                pass

            # create role node scoped to scenario when available
            self.graph.create_role_node(name, getattr(self, "_current_scenario", None))


    def create_relationship(self, source, target):
        # create relationship scoped to current scenario context if set
        self.graph.create_relationship(source, target, getattr(self, "_current_scenario", None))

    def validate_scenario(self, scenario):

        node_names = {node["name"] for node in scenario.get("nodes", [])}

        # Check duplicate nodes
        if len(node_names) != len(scenario.get("nodes", [])):
            raise ValueError("Duplicate node names found in scenario")

        # Validate relationships
        for rel in scenario.get("relationships", []):
            if rel.get("from") not in node_names:
                raise ValueError(f"Invalid relationship: {rel.get('from')} not defined")

            if rel.get("to") not in node_names:
                raise ValueError(f"Invalid relationship: {rel.get('to')} not defined")


    def build_scenario(self, scenario):
        # validate scenario payload before proceeding
        self.validate_scenario(scenario)

        scenario_name = scenario["scenario_name"]

        # 1. Create Scenario Node
        self.graph.create_scenario_node(scenario_name)

        # 2. Create Nodes
        for node in scenario["nodes"]:

            if node["type"] == "User":
                self.create_node("User", node["name"])

            elif node["type"] == "Role":
                self.create_node("Role", node["name"])

            # Link node to scenario
            self.graph.link_to_scenario(scenario_name, node["name"])

        # 3. Create Relationships (SCENARIO-SAFE)
        for rel in scenario["relationships"]:
            self.graph.create_relationship(
                rel["from"],
                rel["to"],
                scenario_name
            )

        return {"status": "scenario built"}