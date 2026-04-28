from app.database.neo4j_connection import neo4j_db

def detect_attack_paths():

    query = """
    MATCH p=(u:User)-[:CAN_ASSUME*1..4]->(r:Role)-[:CAN_ACCESS|ALLOWS]->(res:Resource)
    RETURN [n IN nodes(p) | n.name] AS path
    """

    results = neo4j_db.run_query(query)

    unique_paths = set()
    alerts = []

    for r in results:

        path_tuple = tuple(r["path"])

        if path_tuple not in unique_paths:
            unique_paths.add(path_tuple)

            path = r["path"]
            length = len(path)

            risk_score = 0

            # 🔹 Rule 1: Longer chain = more risk
            risk_score += length * 2

            # 🔹 Rule 2: Admin involved
            if any("admin" in node.lower() for node in path):
                risk_score += 5

            # 🔹 Rule 3: Wildcard
            if "WildcardPrincipal" in path:
                risk_score += 7

            alerts.append({
                "alert": "Privilege Escalation Path",
                "path": path,
                "length": length,
                "risk_score": risk_score,
                "severity": "HIGH" if risk_score > 10 else "MEDIUM"
            })

    return alerts