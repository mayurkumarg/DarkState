import boto3
from botocore.config import Config
from app.graph.graph_builder import GraphBuilder


class CloudCollector:

    def __init__(self):

        # connect to LocalStack IAM
        self.iam = boto3.client(
            "iam",
            endpoint_url="http://localhost:4566",
            aws_access_key_id="test",
            aws_secret_access_key="test",
            region_name="us-east-1",
            config=Config(connect_timeout=2, read_timeout=2, retries={"max_attempts": 0})
        )

        # graph builder
        self.graph = GraphBuilder()

    def list_users(self):

        response = self.iam.list_users()

        users = []

        for user in response.get("Users", []):

            username = user["UserName"]

            users.append(username)

            # store user node in graph
            self.graph.create_user_node(username)

        return users

    def list_roles(self):

        response = self.iam.list_roles()

        roles = []

        for role in response.get("Roles", []):

            role_name = role["RoleName"]

            roles.append(role_name)

            # store role in graph
            self.graph.create_role_node(role_name)

        return roles
    
    def create_test_relationships(self):

        # DevUser -> SupportRole
        self.graph.create_assume_role_relationship(
            "DevUser",
            "SupportRole"
        )

        # SupportRole -> AdminRole
        self.graph.create_assume_role_relationship(
            "SupportRole",
            "AdminRole"
        )