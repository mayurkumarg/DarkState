from neo4j import GraphDatabase

class Neo4jConnection:

    def __init__(self):
        self.driver = GraphDatabase.driver(
            "bolt://localhost:7687",
            auth=("neo4j", "darkstate123")  #NAME: neo4j
        )                                   #PSSWD: darkstate123

    def close(self):
        self.driver.close()

    def run_query(self, query, parameters=None):
        with self.driver.session() as session:
            result = session.run(query, parameters)
            return [record for record in result]


# create global connection
neo4j_db = Neo4jConnection()