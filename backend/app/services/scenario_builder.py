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

            self.graph.create_user_node(name)


        elif node_type == "Role":

            policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}'

            try:
                self.iam.create_role(
                    RoleName=name,
                    AssumeRolePolicyDocument=policy
                )
            except:
                pass

            self.graph.create_role_node(name)


    def create_relationship(self, source, target):

        self.graph.create_relationship(source, target)


    def build_scenario(self, scenario):

        for node in scenario["nodes"]:
            self.create_node(node["type"], node["name"])

        for rel in scenario["relationships"]:
            self.create_relationship(rel["from"], rel["to"])

        return {"status": "scenario built"}