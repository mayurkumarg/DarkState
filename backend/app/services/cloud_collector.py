import boto3
from app.graph.graph_builder import GraphBuilder


class CloudCollector:

    def __init__(self):

        # connect to LocalStack IAM
        self.iam = boto3.client(
            "iam",
            endpoint_url="http://localhost:4566",
            aws_access_key_id="test",
            aws_secret_access_key="test",
            region_name="us-east-1"
        )

        self.s3 = boto3.client(
            "s3",
            endpoint_url="http://localhost:4566",
            aws_access_key_id="test",
            aws_secret_access_key="test"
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
    

    def build_cloud_graph(self):

        users = self.list_users()
        roles = self.list_roles()


    def extract_assume_role_relationships(self):

        roles = self.iam.list_roles()["Roles"]

        for role in roles:

            role_name = role["RoleName"]

            policy = role.get("AssumeRolePolicyDocument", {})
            statements = policy.get("Statement", [])

            if not isinstance(statements, list):
                statements = [statements]

            for stmt in statements:

                actions = stmt.get("Action", [])

                if not isinstance(actions, list):
                    actions = [actions]

                # ✅ Handle multiple actions
                if "sts:AssumeRole" in actions:

                    principal = stmt.get("Principal", {})
                    aws_entities = principal.get("AWS", [])

                    if not isinstance(aws_entities, list):
                        aws_entities = [aws_entities]

                    for entity in aws_entities:

                        if entity == "*":
                            name = "WildcardPrincipal"

                            self.graph.create_user_node(name)
                            self.graph.create_role_node(role_name)
                            self.graph.create_assume_role_relationship(name, role_name)

                            continue  # 🔥 important fix

                        name = entity.split("/")[-1]

                        self.graph.create_user_node(name)
                        self.graph.create_role_node(role_name)
                        self.graph.create_assume_role_relationship(name, role_name)
                        

    def extract_s3_buckets(self):

        buckets = self.s3.list_buckets().get("Buckets", [])

        for bucket in buckets:
            name = bucket["Name"]

            self.graph.create_resource_node(name)


    def extract_role_policies(self):

        roles = self.iam.list_roles()["Roles"]

        for role in roles:
            role_name = role["RoleName"]

            # 🔹 Attached policies
            attached_policies = self.iam.list_attached_role_policies(
                RoleName=role_name
            ).get("AttachedPolicies", [])

            for policy in attached_policies:

                policy_arn = policy["PolicyArn"]

                policy_version = self.iam.get_policy(PolicyArn=policy_arn)
                version_id = policy_version["Policy"]["DefaultVersionId"]

                policy_doc = self.iam.get_policy_version(
                    PolicyArn=policy_arn,
                    VersionId=version_id
                )["PolicyVersion"]["Document"]

                self.parse_policy(role_name, policy_doc)

            # 🔥 ADD THIS BLOCK (INLINE POLICIES)
            inline_policies = self.iam.list_role_policies(
                RoleName=role_name
            ).get("PolicyNames", [])

            for policy_name in inline_policies:

                policy_doc = self.iam.get_role_policy(
                    RoleName=role_name,
                    PolicyName=policy_name
                )["PolicyDocument"]

                self.parse_policy(role_name, policy_doc)


    def parse_policy(self, role_name, policy_doc):

        statements = policy_doc.get("Statement", [])

        if not isinstance(statements, list):
            statements = [statements]

        for stmt in statements:

            if stmt.get("Effect") != "Allow":
                continue

            actions = stmt.get("Action", [])
            resources = stmt.get("Resource", [])

            if not isinstance(actions, list):
                actions = [actions]

            if not isinstance(resources, list):
                resources = [resources]

            for action in actions:
                for resource in resources:

                    if action.startswith("s3:"):

                        if resource == "*":
                            bucket_name = "ALL_RESOURCES"
                        else:
                            bucket_name = resource.split(":")[-1].replace("/*", "")

                        self.graph.create_resource_node(bucket_name)
                        self.graph.create_access_relationship(role_name, bucket_name)