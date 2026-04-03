from app.database.neo4j_connection import neo4j_db


class GraphBuilder:

    def create_user_node(self, username):

        query = """
        MERGE (u:User {name: $username})
        """

        neo4j_db.run_query(query, {"username": username})


    def create_role_node(self, role_name):

        query = """
        MERGE (r:Role {name: $role_name})
        """

        neo4j_db.run_query(query, {"role_name": role_name})


    def create_assume_role_relationship(self, source, target):

        query = """
        MATCH (a {name:$source})
        MATCH (b {name:$target})
        MERGE (a)-[:CAN_ASSUME]->(b)
        """

        neo4j_db.run_query(query, {"source": source, "target": target})
    
    def create_relationship(self, source, target):

        query = """
        MATCH (a {name:$source})
        MATCH (b {name:$target})
        MERGE (a)-[:CAN_ASSUME]->(b)
        """

        neo4j_db.run_query(query, {
            "source": source,
            "target": target
        })