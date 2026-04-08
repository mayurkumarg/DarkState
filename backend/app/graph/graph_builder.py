from app.database.neo4j_connection import neo4j_db


class GraphBuilder:

    def create_scenario_node(self, scenario_name):

        query = """
        MERGE (s:Scenario {name:$scenario})
        """

        neo4j_db.run_query(query, {"scenario": scenario_name})


    def create_user_node(self, username, scenario):

        query = """
        MERGE (u:User {name:$username, scenario:$scenario})
        """

        neo4j_db.run_query(query, {
            "username": username,
            "scenario": scenario
        })


    def create_role_node(self, role_name, scenario):

        query = """
        MERGE (r:Role {name:$role_name, scenario:$scenario})
        """

        neo4j_db.run_query(query, {
            "role_name": role_name,
            "scenario": scenario
        })


    def link_to_scenario(self, scenario, node_name):

        query = """
        MATCH (s:Scenario {name:$scenario})
        MATCH (n {name:$node, scenario:$scenario})
        MERGE (s)-[:CONTAINS]->(n)
        """

        neo4j_db.run_query(query, {
            "scenario": scenario,
            "node": node_name
        })


    def create_relationship(self, source, target, scenario):

        query = """
        MATCH (a {name:$source, scenario:$scenario})
        MATCH (b {name:$target, scenario:$scenario})
        MERGE (a)-[:CAN_ASSUME]->(b)
        """

        neo4j_db.run_query(query, {
            "source": source,
            "target": target,
            "scenario": scenario
        })
    def create_user_node(self, username, scenario_name=None):

        if scenario_name:
            query = """
            MERGE (u:User {name: $username, scenario: $scenario_name})
            RETURN u
            """
            neo4j_db.run_query(query, {"username": username, "scenario_name": scenario_name})
        else:
            query = """
            MERGE (u:User {name: $username})
            RETURN u
            """
            neo4j_db.run_query(query, {"username": username})


    def create_role_node(self, role_name, scenario_name=None):

        if scenario_name:
            query = """
            MERGE (r:Role {name: $role_name, scenario: $scenario_name})
            RETURN r
            """
            neo4j_db.run_query(query, {"role_name": role_name, "scenario_name": scenario_name})
        else:
            query = """
            MERGE (r:Role {name: $role_name})
            RETURN r
            """
            neo4j_db.run_query(query, {"role_name": role_name})


    def create_assume_role_relationship(self, source, target, scenario_name=None):
        # Alias to create_relationship to keep API stable
        return self.create_relationship(source, target, scenario_name)


    def create_relationship(self, source, target, scenario_name=None):
        """
        Create a CAN_ASSUME relationship between two nodes.

        If `scenario_name` is provided, match the nodes that belong to that Scenario
        (via :CONTAINS) so relationships are scoped per scenario. Otherwise, match
        nodes globally by name (legacy behavior).
        """

        if scenario_name:
            query = """
            MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(a {name:$source, scenario:$scenario_name})
            MATCH (s)-[:CONTAINS]->(b {name:$target, scenario:$scenario_name})
            MERGE (a)-[:CAN_ASSUME]->(b)
            RETURN a,b
            """

            neo4j_db.run_query(query, {
                "source": source,
                "target": target,
                "scenario_name": scenario_name
            })
        else:
            query = """
            MATCH (a {name:$source})
            MATCH (b {name:$target})
            MERGE (a)-[:CAN_ASSUME]->(b)
            """

            neo4j_db.run_query(query, {
                "source": source,
                "target": target
            })

    def create_scenario_node(self, scenario_name):

        query = """
        MERGE (s:Scenario {name: $scenario_name})
        """

        neo4j_db.run_query(query, {"scenario_name": scenario_name})


    def link_to_scenario(self, scenario_name, node_name):
        # Link the scenario to the node created with the same scenario property.
        # Only link if a scenario-scoped node exists.
        query = """
        MATCH (s:Scenario {name:$scenario_name})
        MATCH (n {name:$node, scenario:$scenario_name})
        MERGE (s)-[:CONTAINS]->(n)
        """

        neo4j_db.run_query(query, {
            "scenario_name": scenario_name,
            "node": node_name
        })


    def delete_scenario_and_contents(self, scenario_name):
        """
        Safely delete a Scenario and its nodes/relationships.

        Behavior:
        - Delete nodes that are only connected to the scenario (degree == 1).
        - Remove the :CONTAINS relationships between the scenario and any remaining nodes.
        - Delete the Scenario node itself.
        This avoids removing shared nodes that are part of other scenarios.
        """

        # 1) Delete nodes that only belong to this scenario
        # Count relationships on the node and delete when count==1 (only the CONTAINS link)
        query_delete_isolated = """
        MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(n)
        OPTIONAL MATCH (n)-[r]-()
        WITH n, COUNT(r) AS deg
        WHERE deg = 1
        DETACH DELETE n
        """

        neo4j_db.run_query(query_delete_isolated, {"scenario_name": scenario_name})

        # 2) Remove CONTAINS relationships from this scenario to any remaining nodes
        query_remove_contains = """
        MATCH (s:Scenario {name:$scenario_name})-[r:CONTAINS]->()
        DELETE r
        """

        neo4j_db.run_query(query_remove_contains, {"scenario_name": scenario_name})

        # 3) Delete the scenario node
        query_delete_scenario = """
        MATCH (s:Scenario {name:$scenario_name})
        DELETE s
        """

        neo4j_db.run_query(query_delete_scenario, {"scenario_name": scenario_name})