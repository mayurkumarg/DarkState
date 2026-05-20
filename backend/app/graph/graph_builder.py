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
    def create_user_node(self, username, scenario_name=None, allowed_permissions=None, tenant_id: str = None):
        params = {"username": username}
        if scenario_name:
            params["scenario_name"] = scenario_name
            query = """
            MERGE (u:User {name: $username, scenario: $scenario_name})
            """
            if allowed_permissions is not None:
                query += " SET u.allowed_permissions = $allowed_permissions"
                params["allowed_permissions"] = allowed_permissions
            if tenant_id is not None:
                query += " SET u.tenant_id = $tenant_id"
                params["tenant_id"] = tenant_id
            neo4j_db.run_query(query, params)
        else:
            query = "MERGE (u:User {name: $username})"
            if allowed_permissions is not None:
                query += " SET u.allowed_permissions = $allowed_permissions"
                params["allowed_permissions"] = allowed_permissions
            if tenant_id is not None:
                query += " SET u.tenant_id = $tenant_id"
                params["tenant_id"] = tenant_id
            neo4j_db.run_query(query, params)


    def create_role_node(self, role_name, scenario_name=None, allowed_permissions=None, tenant_id: str = None):
        params = {"role_name": role_name}
        if scenario_name:
            params["scenario_name"] = scenario_name
            query = """
            MERGE (r:Role {name: $role_name, scenario: $scenario_name})
            """
            if allowed_permissions is not None:
                query += " SET r.allowed_permissions = $allowed_permissions"
                params["allowed_permissions"] = allowed_permissions
            if tenant_id is not None:
                query += " SET r.tenant_id = $tenant_id"
                params["tenant_id"] = tenant_id
            neo4j_db.run_query(query, params)
        else:
            query = "MERGE (r:Role {name: $role_name})"
            if allowed_permissions is not None:
                query += " SET r.allowed_permissions = $allowed_permissions"
                params["allowed_permissions"] = allowed_permissions
            if tenant_id is not None:
                query += " SET r.tenant_id = $tenant_id"
                params["tenant_id"] = tenant_id
            neo4j_db.run_query(query, params)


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


    def create_resource_node(self, resource_name, resource_type="Resource", scenario_name=None, tenant_id: str = None):
        """
        Create a :Resource node in the graph.
        resource_type holds the AWS service type, e.g. "S3Bucket", "SecretsManager".
        """
        if scenario_name:
            params = {
                "resource_name": resource_name,
                "resource_type": resource_type,
                "scenario_name": scenario_name,
            }
            query = """
            MERGE (r:Resource {name: $resource_name, resource_type: $resource_type, scenario: $scenario_name})
            """
            if tenant_id is not None:
                query += " SET r.tenant_id = $tenant_id"
                params["tenant_id"] = tenant_id
            neo4j_db.run_query(query, params)
        else:
            params = {
                "resource_name": resource_name,
                "resource_type": resource_type,
            }
            query = """
            MERGE (r:Resource {name: $resource_name, resource_type: $resource_type})
            """
            if tenant_id is not None:
                query += " SET r.tenant_id = $tenant_id"
                params["tenant_id"] = tenant_id
            neo4j_db.run_query(query, params)


    def create_escalation_edge(self, source, target, method_id, method_name, permissions, severity, effort_score=3, scenario_name=None):
        """
        Create a CAN_ESCALATE relationship between two nodes.
        Stores escalation method metadata on the relationship itself so that
        attack path queries can return per-hop context (method name, permissions,
        severity) without a separate lookup.
        """
        params = {
            "source":       source,
            "target":       target,
            "method_id":    method_id,
            "method_name":  method_name,
            "permissions":  permissions,
            "severity":     severity,
            "effort_score": effort_score,
        }
        if scenario_name:
            params["scenario_name"] = scenario_name
            query = """
            MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(a {name:$source, scenario:$scenario_name})
            MATCH (s)-[:CONTAINS]->(b {name:$target, scenario:$scenario_name})
            MERGE (a)-[e:CAN_ESCALATE {method_id: $method_id}]->(b)
            SET e.method_name  = $method_name,
                e.permissions  = $permissions,
                e.severity     = $severity,
                e.effort_score = $effort_score
            """
        else:
            query = """
            MATCH (a {name:$source})
            MATCH (b {name:$target})
            MERGE (a)-[e:CAN_ESCALATE {method_id: $method_id}]->(b)
            SET e.method_name  = $method_name,
                e.permissions  = $permissions,
                e.severity     = $severity,
                e.effort_score = $effort_score
            """
        neo4j_db.run_query(query, params)


    def create_access_relationship(self, source, target, scenario_name=None):
        """
        Create a HAS_ACCESS relationship from a Role to a Resource.
        Used when a role has been granted access to a specific resource via IAM policy.
        """
        if scenario_name:
            query = """
            MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(a {name:$source, scenario:$scenario_name})
            MATCH (s)-[:CONTAINS]->(b {name:$target, scenario:$scenario_name})
            MERGE (a)-[:HAS_ACCESS]->(b)
            """
            neo4j_db.run_query(query, {
                "source": source,
                "target": target,
                "scenario_name": scenario_name,
            })
        else:
            query = """
            MATCH (a {name:$source})
            MATCH (b {name:$target})
            MERGE (a)-[:HAS_ACCESS]->(b)
            """
            neo4j_db.run_query(query, {"source": source, "target": target})


    def delete_scenario_and_contents(self, scenario_name):
        """
        Delete a Scenario and all nodes/relationships that belong to it.

        All nodes created for a scenario carry a `scenario` property equal to
        the scenario name.  We DETACH DELETE every such node (which also removes
        all their relationships) and then delete the Scenario node itself.
        """

        # Delete all nodes tagged with this scenario (DETACH removes their edges too)
        query_delete_nodes = """
        MATCH (n {scenario: $scenario_name})
        DETACH DELETE n
        """
        neo4j_db.run_query(query_delete_nodes, {"scenario_name": scenario_name})

        # Delete the Scenario node itself
        query_delete_scenario = """
        MATCH (s:Scenario {name: $scenario_name})
        DETACH DELETE s
        """
        neo4j_db.run_query(query_delete_scenario, {"scenario_name": scenario_name})