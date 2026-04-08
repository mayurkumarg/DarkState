import boto3
from botocore.config import Config
from app.graph.graph_builder import GraphBuilder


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


    def build_scenario(self, scenario):
        scenario_name = scenario["scenario_name"]

        # 1. Create Scenario Node
        self.graph.create_scenario_node(scenario_name)

        # 2. Create Nodes
        for node in scenario["nodes"]:

            if node["type"] == "User":
                self.create_node("User", node["name"])
                self.graph.create_user_node(node["name"], scenario_name)

            elif node["type"] == "Role":
                self.create_node("Role", node["name"])
                self.graph.create_role_node(node["name"], scenario_name)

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